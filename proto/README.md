# Pinned metadata descriptors

`metadata-descriptors.bin` is a deterministic FileDescriptorSet exported from the
pinned source's generated Go UserProfile, IdentityProviderConfig, MFAConfig, IamPolicy, GroupPayload and
WorkloadIdentityConfig, AuditLog, ServerConfigPayload and WorkspacePayload descriptors plus their transitive imports. The adjacent
manifest lists every included file. Runtime loads the committed artifact directly;
neither protoc nor Go is required to run the Rust application.

Source SHA: 746a8d401e9ecce10deec8e0069efe67660cef11.
SHA256: 137f30d08f5aca62ecc4c1fdb0c8af8fd555298c85650155a8106b5cd6e40e5d.

```bash
python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --go /path/to/go --check
```

Bytebase store schema provenance/license exceptions: `third-party/bytebase`.
Google protobuf descriptors were exported from google.golang.org/protobuf v1.36.12
(license in `third-party/protobuf`). Google API/type descriptors come from
`google.golang.org/genproto/googleapis/api v0.0.0-20261208174415-ec42e8b014cb`
`google.golang.org/genproto/googleapis/rpc v0.0.0-20261208174415-ec42e8b014cb`,
and `google.golang.org/genproto v0.0.0-20261201194521-28d205f37f71`
(Apache license retained in `third-party/googleapis`). Go-module versions are pinned
by the source revision, not dynamically fetched at Rust runtime.

The protobuf JSON decoder uses DiscardUnknown matching backend/common/util.go.
A descriptor-aware guard additionally rejects duplicate field names/aliases which
prost-reflect otherwise accepts. Current behavior coverage is scoped to the metadata
types used by principal resolution; full API/Connect and all WKT/oneof corner cases
still require interoperability tests before claiming general protobuf JSON parity.

## Public authentication messages

`auth-descriptors.bin` contains the pinned v1 GetAuthenticationInfo request and
response messages, IdentityProviderType, the nested PasswordRestriction with
its enclosing namespace and the imported protobuf Duration. The export groups
the selected descriptors in auth.proto for code generation. It does not
redeclare field numbers. build.rs generates Rust using buffa-build without
invoking Go or protoc. The connect-web oracle independently reads the full
source service descriptors.

Regenerate with `python3 benchmarks/export_auth_descriptors.py --source ../bytebase-source`.
Add `--check` for byte comparison. See benchmarks/results/m2-auth-wire-descriptors.log
for the digest at this milestone.

The Login transport extends this set with LoginRequest, LoginResponse, User,
State, provider contexts, Timestamp and the transitive buf.validate descriptors.
The Rust validator reads the original field options. Only Login's string length
and byte rules are implemented. The generated enums preserve their proto names.
See benchmarks/results/m2-login-wire-descriptors.log for the extended digest.

The REST session gateway also exports LogoutRequest and RefreshRequest.
Their empty field sets drive strict REST parsing and unknown-field errors.
The current digest is in benchmarks/results/m2-auth-rest-descriptors.log.
