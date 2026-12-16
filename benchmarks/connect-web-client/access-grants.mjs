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
const service=registry.getService("bytebase.v1.AccessGrantService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="projects/alpha";
    if (process.argv[5] === "role") {
      const issues = registry.getService("bytebase.v1.IssueService");
      const create = issues.methods.find(m => m.name === "CreateIssue");
      const enumValue = (field, name) => create.output.fields.find(f => f.name === field)
        .enum.values.find(v => v.name === name).number;
      const roleGrant = { role: "roles/projectViewer", user: "users/b@example.com",
        condition: { expression: "true" }, expiration: { seconds: 86400n } };
      const result = await createClient(issues, createConnectTransport({baseUrl,useBinaryFormat:binary}))
        .createIssue({parent,issue:{type:enumValue("type","ROLE_GRANT"),title:"Web role",roleGrant}},opts);
      assert.equal(result.approvalStatus,enumValue("approval_status","PENDING"));
      assert.equal(result.roleGrant.user,roleGrant.user);
      assert.equal(result.roleGrant.expiration.seconds,86400n);
      assert.equal(result.roleGrant.condition.expression,"true");
      records.push({backend,binary,method:"CreateIssue",name:result.name});
      continue;
    }
    const page=await client.listAccessGrants({parent,pageSize:1},opts);
    assert.ok(page.nextPageToken);
    const name=parent+"/accessGrants/a";
    const item=await client.getAccessGrant({name},opts);
    assert.equal(item.expiration.case,"ttl");
    const mine=await client.searchMyAccessGrants({parent},opts);
    assert.equal(mine.accessGrants.length,4);
    assert.ok(mine.accessGrants.every(grant=>grant.creator==="users/a@example.com"));
    await assert.rejects(client.createAccessGrant({parent},opts),e=>e.code===7);
    await assert.rejects(client.activateAccessGrant({name},opts),e=>e.code===7);
    await assert.rejects(client.revokeAccessGrant({name},opts),e=>e.code===7);
    for(const method of ["CreateAccessGrant","ActivateAccessGrant","RevokeAccessGrant","ListAccessGrants","GetAccessGrant","SearchMyAccessGrants"]){
      records.push({backend,binary,method,name});
    }
  }
}
console.log(JSON.stringify(records));
