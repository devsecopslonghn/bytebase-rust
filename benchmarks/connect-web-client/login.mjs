import { createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { createFileRegistry, fromBinary, toJson } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const [goUrl,rustUrl,descriptor,format,method="login",deployment="self"]=process.argv.slice(2);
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
const schema = registry.getMessage("bytebase.v1.LoginResponse");
const binary = format === "proto";
for (const [backend, baseUrl] of [["go",goUrl], ["rust",rustUrl]]) {
  let cookies = [];
  const client = createClient(auth, createConnectTransport({
    baseUrl,
    useBinaryFormat: binary,
    fetch: async (url, init) => {
      const response = await fetch(url, init);
      cookies = response.headers.getSetCookie();
      return response;
    },
  }));
  const headers = {"user-agent":"migration-web-login", origin:"https://example.com"};
  const cookie = () => cookies.map(value => value.split(";",1)[0]).join("; ");
  const switching = method === "switchWorkspace";
  const info = await client.getAuthenticationInfo(switching ? {workspace:"workspaces/ws-a"} : {}, {headers});
  assert.equal(info.workspace,"workspaces/ws-a");
  const signup = method === "signup";
  const input = signup
    ? {email:"signup-"+format+"@example.com",password:"fixture-password",title:"New user"}
    : {email:"a@example.com",password:"fixture-password",workspace:info.workspace,web:true};
  if (switching && deployment === "saas") {
    delete input.password;
    input.emailCode = "859271";
  }
  const user = toJson(schema, await client[switching ? "login" : method](input, {headers}));
  assert.equal(user.user.workspace, info.workspace);
  assert.equal(user.user.name,"users/"+input.email);
  assert.ok(!user.token && !user.mfaTempToken);
  assert.equal(cookies.length,2);
  let initial = cookie();
  assert.match(initial,/access-token=.+/);
  assert.match(initial,/refresh-token=.+/);
  let switched;
  if (switching) {
    const previous = initial;
    switched = toJson(schema, await client.switchWorkspace(
      {workspace:"workspaces/ws-b",web:true}, {headers:{...headers,cookie:previous}}));
    assert.equal(switched.user.workspace,"workspaces/ws-b");
    assert.equal(switched.user.name,user.user.name);
    assert.ok(!switched.token && !switched.mfaTempToken);
    assert.equal(cookies.length,2);
    initial = cookie();
    assert.notEqual(previous,initial);
    await assert.rejects(client.refresh({}, {headers:{...headers,cookie:previous}}),
      error => error.code === 16 && error.rawMessage === "invalid refresh token");
  }
  await client.refresh({}, {headers:{...headers,cookie:initial}});
  assert.equal(cookies.length,2);
  const rotated = cookie();
  assert.notEqual(rotated,initial);
  await client.logout({}, {headers:{...headers,cookie:rotated}});
  assert.equal(cookie(),"access-token=; refresh-token=");
  await assert.rejects(client.refresh({}, {headers:{...headers,cookie:rotated}}),
    error => error.code === 16 && error.rawMessage === "invalid refresh token");
  if (switching) {
    await assert.rejects(client.switchWorkspace({workspace:"x".repeat(257)}, {headers}),
      error => error.code === 3 && error.rawMessage === "validation error: workspace: must be at most 256 characters");
    assert.ok(switched.user.profile.lastLoginTime);
    delete switched.user.profile.lastLoginTime;
  } else await assert.rejects(client[method]({...input,password:"é".repeat(257)}, {headers}),
    error => error.code === 3 && error.rawMessage === "validation error: password: must be at most "+(signup ? 72 : 512)+" bytes");
  records.push({backend,format,user,switched,rotated:true,revoked:true,oversizeRejected:true});
}
assert.deepEqual(records[0].user,records[1].user);
assert.deepEqual(records[0].switched,records[1].switched);
console.log(JSON.stringify(records));
