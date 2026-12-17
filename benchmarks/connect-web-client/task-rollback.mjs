import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const token=readFileSync(0,"utf8");
const [goUrl,rustUrl,descriptor,engine]=process.argv.slice(2);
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
const service=registry.getService("bytebase.v1.RolloutService");
const records=[];
for(const binary of [false,true]){
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    const parent="projects/alpha/plans/5/rollout/stages/prod/tasks/1";
    const name=parent+"/taskRuns/2";
    const preview=await client.previewTaskRunRollback({name},opts);
    if(engine==="mysql"){
      assert.ok(preview.statement.includes("INSERT INTO `demo`.`users`"));
      assert.ok(preview.statement.includes("ON DUPLICATE KEY UPDATE `balance` = VALUES(`balance`)"));
      assert.ok(!preview.statement.includes("`twice`"));
      records.push({backend,binary,engine,method:"PreviewTaskRunRollback"});
      continue;
    }
    assert.ok(preview.statement.includes('INSERT INTO "public"."users"'));
    assert.ok(preview.statement.includes('EXCLUDED."Display;Name"'));
    assert.ok(preview.statement.includes('Hà Nội; O'));
    assert.ok(!preview.statement.includes('EXCLUDED."untouched"'));
    records.push({backend,binary,method:"PreviewTaskRunRollback"});
  }
}
console.log(JSON.stringify(records));
