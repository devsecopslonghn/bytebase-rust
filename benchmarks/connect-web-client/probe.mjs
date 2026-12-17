import { createClient, Code, ConnectError } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { fileDesc, serviceDesc } from "@bufbuild/protobuf/codegenv2";
import { file_google_protobuf_struct, file_google_protobuf_wrappers } from "@bufbuild/protobuf/wkt";
import assert from "node:assert/strict";

const [goUrl, rustUrl, descriptor] = process.argv.slice(2);
const service = serviceDesc(fileDesc(descriptor, [file_google_protobuf_struct, file_google_protobuf_wrappers]), 0);
const records = [];
for (const binary of [false, true]) {
  for (const [name, baseUrl] of [["go", goUrl], ["rust", rustUrl]]) {
    const client = createClient(service, createConnectTransport({ baseUrl, useBinaryFormat: binary }));
    const request = { fields: { name: { kind: { case: "stringValue", value: "web-client" } } } };
    const response = await client.echo(request, { headers: { authorization: "Bearer synthetic" } });
    assert.equal(response.fields.name.kind.value, "web-client");
    const integer = await client.integer({ value: 9223372036854775807n });
    assert.equal(integer.value, 9223372036854775807n);
    const denied = { fields: { name: { kind: { case: "stringValue", value: "denied" } } } };
    await assert.rejects(client.echo(denied), (e) => e instanceof ConnectError && e.code === Code.PermissionDenied && e.rawMessage === "synthetic denied");
    records.push({ name, binary, echo: response.fields.name.kind.value, integer: integer.value.toString(), denied: "permission_denied" });
  }
}
console.log(JSON.stringify(records));
