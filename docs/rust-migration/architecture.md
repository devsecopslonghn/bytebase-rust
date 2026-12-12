# Architecture

Observed: Go startup backend/bin/server/main.go and cmd/root.go builds a server
backed by PostgreSQL metadata (backend/migrator/migration/LATEST.sql). Managed target
databases are separate from metadata. backend/server/grpc_routes.go registers
Connect handlers; echo_routes.go supplies HTTP, directory sync, OAuth2, MCP, LSP,
metrics and frontend fallback. frontend/package.json uses React/TypeScript and
@connectrpc/connect-web. Runners live under backend/runner.

Proposed: retain the frontend; port the backend into Rust in vertical slices.
M1 uses Axum/Tokio only for HTTP and process lifecycle. This does not select a
Connect/protobuf implementation. Plain serde defaults or tonic alone are not
assumed compatible. Metadata access, CEL evaluation and engine parser replacements
remain undecided pending executable probes. Do not create empty domain layers.
No Go subprocess/FFI will be used by the Rust application in M1; the Go reference
probe is a development-only oracle. No scheduler or database is touched in M1.

Current M2 slice: the runtime is provisionally mounted for one actual Logout RPC,
using shared bounded PostgreSQL metadata pooling, loaded server secret, token parsing,
principal/membership, refresh revocation and DB audit. Other auth/product methods are
not registered. Runtime/strict-codec/cancellation/config/cache gaps remain explicit;
see logout-slice.md and connect-runtime-evaluation.md. No fake successful service
implementations or Go runtime sidecar is introduced.
