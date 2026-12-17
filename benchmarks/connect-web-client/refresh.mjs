import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const [goUrl,rustUrl,descriptor,token]=process.argv.slice(2);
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
const auth=registry.getService("bytebase.v1.AuthService");
assert.ok(auth);
const records=[];
for(const [backend,baseUrl] of [["go",goUrl],["rust",rustUrl]]) {
  for(const binary of [false,true]) {
    let cookies=[];
    const client=createClient(auth,createConnectTransport({baseUrl,useBinaryFormat:binary,fetch:async (input,init)=>{
      const response=await fetch(input,init);cookies=response.headers.getSetCookie();return response;
    }}));
    const initial=`access-token=${token}; refresh-token=node-${binary?"proto":"json"}`;
    let cookie=initial;
    for(let rotation=0;rotation<2;rotation++) {
      await client.refresh({}, {headers:{cookie,"user-agent":"migration-refresh-web"}});
      assert.equal(cookies.length,2);
      cookie=cookies.map(value=>value.split(";",1)[0]).join("; ");
    }
    let code;
    try {await client.refresh({}, {headers:{cookie:initial}});assert.fail("spent session accepted");}
    catch(error){assert.equal(error.code,16);assert.equal(error.rawMessage,"invalid refresh token");code=error.code;}
    records.push({backend,binary,rotations:2,replay_code:code,cookie});
  }
}
console.log(JSON.stringify(records));
