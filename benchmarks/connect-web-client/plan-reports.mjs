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
const service=registry.getService("bytebase.v1.PlanService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const name="projects/alpha/plans/39/planCheckRun";
    const result=await client.getPlanCheckRun({name},opts);
    assert.equal(result.name,name);
    assert.equal(result.results.length,1);
    assert.equal(result.results[0].code,7);
    records.push({backend,binary,method:"GetPlanCheckRun"});
    const insert=await client.getPlanCheckRun({name:"projects/alpha/plans/941/planCheckRun"},opts);
    const report=insert.results[0].report;
    assert.equal(report.case,"sqlSummaryReport");
    assert.equal(report.value.affectedRows,4n);
    assert.deepEqual(report.value.statementTypes,[60]);
    records.push({backend,binary,method:"GetPlanCheckRun",id:941});
    for(const id of [51,52,53,55,57,59]){
      const name="projects/alpha/plans/"+id+"/planCheckRun";
      const check=await client.getPlanCheckRun({name},opts);
      assert.equal(check.name,name);
      assert.equal(check.results.length,1);
      assert.equal(check.results[0].code,1);
      assert.equal(check.results[0].title,"Check failed");
      records.push({backend,binary,method:"GetPlanCheckRun",id});
    }
  }
}
console.log(JSON.stringify(records));
