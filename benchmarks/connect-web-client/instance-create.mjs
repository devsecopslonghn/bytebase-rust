import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { fromJson, createFileRegistry, fromBinary } from "@bufbuild/protobuf";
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
const service=registry.getService("bytebase.v1.InstanceService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary,jsonOptions:{registry}}));
    const opts={headers:{Authorization:"Bearer "+token}};
    if (process.argv[5] === "neon") {
      const page = await client.discoverNeonBranches({
        parent: "projects/alpha", projectId: "project", apiKey: "synthetic-neon-key-ok"
      }, opts);
      assert.deepEqual(page.branches.map(branch=>branch.branchId), ["br1","br2","br3"]);
      assert.equal(page.nextPageToken,"");
      records.push({backend,binary,method:"DiscoverNeonBranches",branches:page.branches.length});
      const result = await client.importInstances({
        parent: "projects/alpha",
        credential: {case: "neonCredential", value: {apiKey: "synthetic-neon-key-ok"}},
        imports: [{instanceId: "import-web", instance: {title: "Web", environment: "environments/not-present"},
          username: "owner", connectionDatabase: "missing",
          source: {case: "neonBranch", value: {projectId: "project", branchId: "br1"}}}]
      }, opts);
      assert.equal(result.results.length, 1);
      const {outcome} = result.results[0];
      assert.equal(outcome.case, "failure");
      assert.equal(outcome.value.creationOutcome, 1);
      assert.equal(outcome.value.status.code, 9);
      assert.equal(outcome.value.status.details[0].typeUrl,"type.googleapis.com/google.rpc.ErrorInfo");
      records.push({backend,binary,method:"ImportInstances",code:outcome.value.status.code});
      continue;
    }
    await assert.rejects(client.prepareSampleProjectInstance({parent:"projects/alpha"},opts), error => {
      assert.equal(error.code,9);
      assert.equal(error.rawMessage,"self-host sample requires embedded PostgreSQL");
      records.push({backend,binary,method:"PrepareSampleProjectInstance",code:error.code});
      return true;
    });
    for(const parent of [undefined,"projects/alpha"]){
      const instanceId="web-"+(binary?"binary":"json")+(parent?"-local":"");
      const instance=fromJson(registry.getMessage("bytebase.v1.Instance"),{
        engine:"MYSQL",title:instanceId,
        dataSources:[{id:"admin",type:"ADMIN",host:"127.0.0.1",port:"1"}]
      });
      const result=await client.createInstance({parent,instanceId,instance},opts);
      assert.equal(result.name,(parent?parent+"/":"")+"instances/"+instanceId);
      assert.equal(result.title,instanceId);
      records.push({backend,binary,method:"CreateInstance",name:result.name});
    }
  }
}
console.log(JSON.stringify(records));
