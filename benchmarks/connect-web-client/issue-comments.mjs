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
  for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]){
    const client=createClient(service,createConnectTransport({baseUrl,useBinaryFormat:binary}));
    const opts={headers:{Authorization:"Bearer "+token}};
    if(process.argv[5]==="findings"){
      const group=await client.listIssueComments({parent:"projects/alpha/issues/302"},opts);
      const roots=group.issueComments.filter(c=>c.reviewMetadata);
      assert.equal(roots.length,2);
      for(const root of roots){
        assert.equal(root.statementAnchor.spec,"s");
        assert.deepEqual(root.reviewMetadata.codes,["WH101"]);
        assert.ok(root.comment.includes("WHERE"));
      }
      records.push({backend,binary,method:"ListIssueComments"});
      continue;
    }
    const parent="projects/alpha/issues/1";
    const root=parent+"/issueComments/b";
    const single=await client.getIssueComment({name:root},opts);
    assert.equal(single.statementAnchor.spec,"spec");
    const group=await client.listIssueComments({parent,filter:'root == "'+root+'"'},opts);
    assert.equal(group.issueComments.length,1);
    assert.equal(group.issueComments[0].root,root);
    records.push({backend,binary,method:"GetIssueComment"},{backend,binary,method:"ListIssueComments"});
  }
}
console.log(JSON.stringify(records));
