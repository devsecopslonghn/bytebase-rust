import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary, toJson } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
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
const auth=registry.getService("bytebase.v1.AuthService");
assert.ok(auth);
const records = [];
const schema = registry.getMessage("bytebase.v1.AuthenticationInfo");
for (const [backend, baseUrl] of [["go", goUrl], ["rust", rustUrl]]) {
  for (const binary of [false, true]) {
    const client = createClient(auth, createConnectTransport({baseUrl, useBinaryFormat: binary}));
    for (const workspace of ["", "workspaces/ws-a", "workspaces/missing", "bad"]) {
      let result;
      if (!workspace || workspace === "workspaces/ws-a") {
        result = toJson(schema, await client.getAuthenticationInfo({workspace}));
        assert.equal(result.workspace, "workspaces/ws-a");
        assert.deepEqual(result.identityProviders.map(p => p.name), ["idps/a", "idps/z"]);
        assert.equal(result.identityProviders[0].authorizationRequest.clientId, "browser");
        assert.equal(result.restriction.passwordRestriction.minLength, 8);
      } else {
        try {
          await client.getAuthenticationInfo({workspace});
          assert.fail("invalid workspace accepted");
        } catch (error) {
          assert.equal(error.code, 3);
          result = {code: error.code, message: error.rawMessage};
        }
      }
      const prior = records.find(r => r.workspace === workspace);
      if (prior) assert.deepEqual(result, prior.result);
      records.push({backend, binary, workspace, result});
    }
  }
}
console.log(JSON.stringify(records));
