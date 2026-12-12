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
const service=registry.getService("bytebase.v1.InstanceRoleService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    for(const parent of ["instances/shared","projects/alpha/instances/local"]){
      const reply=await client.listInstanceRoles({parent},opts);
      assert.deepEqual(reply.roles.map(r=>r.roleName),["reader","simple","empty","team user","plugin"]);
      assert.equal(reply.roles[1].attribute,undefined);
      assert.equal(reply.roles[2].attribute,"");
      assert.ok(reply.roles[3].attribute.includes("<redacted>"));
      assert.ok(!JSON.stringify(reply).includes("SYNTHETIC_MARKER"));
      records.push({backend,binary,parent,count:reply.roles.length});
    }
  }
}
console.log(JSON.stringify(records));
