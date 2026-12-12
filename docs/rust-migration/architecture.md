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
