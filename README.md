# Bytebase Rust migration

Work in progress: full Go backend replacement of
[devsecopslonghn/bytebase](https://github.com/devsecopslonghn/bytebase).
React/TypeScript frontend is retained for compatibility testing.

The first slice implements nonembedded HTTP health and security headers. It has
no metadata, authentication, ConnectRPC, query execution or job runner yet.
Do not use it as a replacement for Bytebase in production.

```bash
cargo build --locked
BYTEBASE_LISTEN=127.0.0.1:8080 BYTEBASE_SAAS=false cargo run --locked
curl -i http://127.0.0.1:8080/healthz
```

Defaults: loopback port 8080, self-hosted headers. BYTEBASE_SAAS accepts only true
or false. SIGINT/SIGTERM drains requests for up to 10 seconds. TLS termination,
development CORS and embedded frontend CSP hashes remain future work.

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
python3 benchmarks/verify_http.py --source ../bytebase-source --go /path/to/go
```

The differential harness requires Go 1.27.5 and the pinned separate source checkout;
it extracts source functions without changing that repository. Go is a test-only
dependency, not required to run the Rust binary. It compares headers, status and
body, excluding transport-generated date/length headers; no performance claim.

See [progress](docs/rust-migration/progress.md),
[feature matrix](docs/rust-migration/feature-matrix.yaml) and
[results](docs/rust-migration/results.md) for evidence and remaining scope.

Translated Bytebase portions retain their notices under
[third-party/bytebase](third-party/bytebase/LICENSE). See the source revision record
for component licensing; there is no blanket license assertion for future ports.

M2 now includes token issuance/verification primitives in `src/auth/tokens.rs`,
with cross-language fixtures. These are not wired to authentication endpoints;
live principal/workspace authorization and session persistence are still pending.

```bash
cargo build --locked --release --bins --examples
python3 benchmarks/verify_tokens.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/token_probe
```

Session-store operations now run against an existing PostgreSQL metadata schema.
The server does not yet connect these operations to auth endpoints or migrate metadata.
The differential gate requires PostgreSQL binaries (`initdb`, `pg_ctl`, `createdb`,
`psql`, or `pg_config` to find them) and starts/removes its own isolated Unix-socket
cluster, loading the full pinned schema into separate Go and Rust databases.

```bash
python3 benchmarks/verify_sessions.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/session_probe
```

Principal resolution now reads real account/IAM/group metadata, with protobuf JSON
validated from the pinned descriptor artifact. This currently covers uncached reads;
cache parity, role authorization and live auth RPC wiring remain pending.

```bash
python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --go /path/to/go --check
python3 benchmarks/verify_principals.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/principal_probe
```

Connect runtime selection has a separate dev-only interoperability probe. Its normal
regression gate preserves known discrepancies; it does **not** certify Connect or
Bytebase API parity. See [evaluation](docs/rust-migration/connect-runtime-evaluation.md).

```bash
npm --prefix benchmarks/connect-web-client ci --ignore-scripts --no-audit --no-fund
python3 benchmarks/verify_connect.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/examples/connect_probe
```
