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
  const parent="projects/alpha";
  const name=parent+"/issues/"+(binary?32:31);
  let expected;
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const results=[];
    for(const method of ["rejectIssue","requestIssue","approveIssue"]){
      const result=await client[method]({name,comment:"web"},opts);
      assert.equal(result.name,name);
      assert.ok(result.updateTime);
      delete result.updateTime;
      results.push(result);
      records.push({backend,binary,method});
    }
    await client.batchUpdateIssuesStatus({parent,issues:[name,name],status:3,reason:"web"},opts);
    records.push({backend,binary,method:"batchUpdateIssuesStatus"});
    if(expected)assert.deepEqual(results,expected);
    expected=results;
  }
}
console.log(JSON.stringify(records));
