# Bytebase Rust migration

Work in progress: full backend replacement of
[devsecopslonghn/bytebase](https://github.com/devsecopslonghn/bytebase), retaining
React/TypeScript as the compatibility client.

Current server behavior: nonembedded HTTP health/security headers, plus actual Connect
`AuthService/Logout` and `AuthService/Refresh` when existing PostgreSQL metadata is configured. Logout revokes
refresh sessions, clears cookies and writes workspace audits using real token/principal/
membership checks. Refresh consumes and rotates real sessions, checks conditional workspace
membership and preserves absolute session expiry. Login/signup, project APIs, role/CEL authorization, query
execution, engines/jobs, metadata migration and full frontend flows remain incomplete.
This is not yet a production replacement for Bytebase.

```bash
cargo build --locked
BYTEBASE_LISTEN=127.0.0.1:8080 BYTEBASE_SAAS=false cargo run --locked
curl -i http://127.0.0.1:8080/healthz
```

Defaults: loopback port 8080, self-hosted headers. BYTEBASE_SAAS accepts true/false.
SIGINT/SIGTERM drains for up to 10 seconds. Optional BYTEBASE_METADATA_URL enables
these auth routes against an already initialized disposable/local schema, with explicit
`sslmode=disable`. Startup reads its existing global auth secret; it does not create
or migrate metadata. Metadata TLS, source CLI/config compatibility, development CORS,
embedded frontend assets and remaining protocol/config behavior are unfinished.
BYTEBASE_RELEASE_MODE selects pinned license verification keys (`dev`, the default,
or `prod`); it is a startup setting, never a request parameter.

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
npm --prefix benchmarks/connect-web-client ci --ignore-scripts --no-audit --no-fund
python3 benchmarks/verify_http.py --source ../bytebase-source --go /path/to/go --binary target/release/bytebase-rust
python3 benchmarks/verify_tokens.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/token_probe
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/cel_probe
python3 benchmarks/export_cel_patch.py --check
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/iam_condition_probe --variant partial --fixtures benchmarks/fixtures/cel-partial-expressions.json
python3 benchmarks/verify_cel_limits.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/iam_condition_probe
python3 benchmarks/verify_workspaces.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/workspace_probe
python3 benchmarks/verify_sessions.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/session_probe
python3 benchmarks/verify_principals.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/principal_probe
python3 benchmarks/verify_credentials.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/credential_probe
python3 benchmarks/verify_mfa.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/mfa_probe
python3 benchmarks/verify_login_workspace.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/login_workspace_probe
python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --go /path/to/go --check
python3 benchmarks/export_license_config.py --source ../bytebase-source --go /path/to/go --check
python3 benchmarks/verify_session_policy.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/session_policy_probe
python3 benchmarks/verify_connect.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/examples/connect_probe
python3 benchmarks/verify_logout.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/bytebase-rust
python3 benchmarks/verify_refresh.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/bytebase-rust
```

Go 1.27.5 and the pinned separate source checkout are development-oracle prerequisites;
neither Go nor protoc is needed to run the Rust binary. PostgreSQL gates require
`initdb`, `pg_ctl`, `createdb`, `psql`, and the full-app gate also `pg_dump` (`pg_config`
can locate binaries). They create and remove isolated Unix-socket clusters/databases.
No production metadata is used by these harnesses. Connect-web uses source lockfile
package versions and Node 22; browser CORS/cookies and UI workflows remain unverified.

The synthetic Connect runtime gate preserves documented discrepancies; it does not
certify full Connect parity. See [evaluation](docs/rust-migration/connect-runtime-evaluation.md)
and [actual Logout scope](docs/rust-migration/logout-slice.md). Cold principal reads
are tested; cache TTL/invalidation, request cancellation and other listed gaps still
count as incomplete for the full migration. No memory improvement claim is made.
Signed license/effective entitlement, workspace session durations and cookie issuance
are implemented dependencies, with 74 Go/Rust differential cases, and are now wired
into Refresh. See [session policy scope](docs/rust-migration/session-policy.md).
The development CEL candidate matches 101/134 outcomes; 33 known differences prevent
auth adoption. See [CEL evaluation](docs/rust-migration/cel-runtime-evaluation.md).
The local checked partial CEL fork matches all 2,488 expanded outcomes, and conditional
workspace discovery passes 47 real-Store comparisons. See [scope and remaining gaps](docs/rust-migration/partial-cel-workspace.md);
Refresh uses this workspace read. Fork provenance, licenses and reviewable source
patch are in crates/bytebase-cel. See [Refresh scope and known diagnostic gaps](docs/rust-migration/refresh-slice.md)
for full-app session rotation and cancellation evidence.
The password credential stage and atomic login-attempt store are implemented and
compared with actual Go Store/auth functions. This dependency does not expose Login;
workspace provisioning, restrictions, response/profile and audit integration remain
required. See [credential scope](docs/rust-migration/password-credentials.md).
MFA completion now uses signed identity, real OTP/recovery checks and metadata writes
with shared lockout. Its 214 comparisons preserve measured source recovery overlap
limits; challenge issuance and full Login integration remain pending. See
[MFA scope and overlap evidence](docs/rust-migration/mfa-credentials.md).
Login workspace preference/last/conditional membership selection passes 55 source
comparisons, including real password->selection composition. Provisioning and full
Login remain incomplete. See [selection scope](docs/rust-migration/login-workspace.md).

See [progress](docs/rust-migration/progress.md),
[feature matrix](docs/rust-migration/feature-matrix.yaml),
[results](docs/rust-migration/results.md) and
[descriptor provenance](proto/README.md). Translated Bytebase portions retain source
license exceptions/notices in third-party/bytebase; descriptor/Go notices are retained
under third-party. There is no blanket MIT relicensing claim for the rewrite.
