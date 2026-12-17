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
const service=registry.getService("bytebase.v1.AuditLogService");
const records=[];
for(const binary of [false,true]){
  for(const format of [1,2,4]){
    let expected;
    for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
      const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
      const opts={headers:{Authorization:"Bearer "+token}};
      const result=await client.exportAuditLogs({parent:"projects/alpha",filter:'severity == "WARNING"',format},opts);
      if(format===4){
        assert.deepEqual(Array.from(result.content.slice(0,4)),[80,75,3,4]);
      }else{
        assert.ok(new TextDecoder().decode(result.content).includes("=1+2"));
        if(expected)assert.deepEqual(expected,result.content);
        expected=result.content;
      }
      records.push({backend,binary,format});
    }
  }
}
console.log(JSON.stringify(records));
