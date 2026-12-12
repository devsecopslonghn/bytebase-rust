# Migration progress

2026-12-12: Initial discovery in a fresh destination checkout (base 261d7f1).
Source pinned to 746a8d401e9ecce10deec8e0069efe67660cef11 in ../bytebase-source.
No previous migration state existed. Work is sequential; no worker agents used.

## Acceptance recorded before implementation

M0: inventory source services, engines, runners, licensing, transports and toolchain;
attempt documented full Go build and retain failure output. A failed prerequisite
is not a working application baseline.

M1: a Rust process binds a configurable loopback address; GET /healthz returns
status 200, body OK, text/plain charset UTF-8 without authentication or metadata.
Security headers match configureEchoRouters/securityHeadersMiddleware for self-hosted
and SaaS modes, including forwarded HTTPS. Compare against extracted pinned Go
functions executed with the original Echo version. Check unsupported methods, unknown
routes, signal shutdown, bind errors, formatting, clippy, tests and release build.
Do not infer complete server/API compatibility from this slice.

## Next milestones

M2: trace bootstrap, sessions, authorization and project listing through PostgreSQL
and the retained React/TypeScript frontend; specify wire/error/state fixtures first.
M3: metadata creation/upgrade, remaining resources and policy evaluation.
M4: target-engine adapters, SQL review/query/export and schema synchronization.
M5: plans/issues/rollouts/task recovery, integrations, packaging, full frontend E2E.
M6: equivalent full-function memory/latency benchmark, five repetitions, parity audit.

Current: M0 discovery/baseline and M1 HTTP slice complete. Full migration remains active.

## M1 completed

89 discovery entries include 24 target engines, API RPC names, HTTP/MCP/LSP/OAuth2/
directory-sync/Stripe surfaces, runners, metadata, policy and packaging. All matrix
source paths validated against the pin. This is an inventory, not 89 specified ports.
Rust nonembedded health/security slice passed 64 differential cases and process
lifecycle checks. Formatting, clippy, test command and release build passed;
`cargo test` contains zero unit tests; the behavioral gate is the Python harness.
Raw differential records and commands are in benchmarks/results and results.md.
Source license notices retained in third-party/bytebase. CI workflow added.

## M0 runtime baseline completed

Full Go build exited 0. The full application initialized metadata schema 3.25.3
on an isolated PostgreSQL 16.16 cluster and GET /healthz returned 200 OK.
Evidence: benchmarks/results/go-baseline.json, go-startup.log and go-baseline-run.log.
SIGTERM stopped the app; pg_ctl stopped PostgreSQL; temporary cluster was deleted.
This is a startup/health baseline, not business-workflow or performance verification.
No benchmark services remain. Source checkout is clean.

Next: trace/specify M2 session/bootstrap/authorization/project-listing contracts,
choose and probe Connect/protojson and PostgreSQL dependencies, then implement the
real auth/project slice and validate it through the retained frontend. Read store
and frontend instructions as applicable. Other 88 matrix entries are incomplete.

## Published checkpoint

M0/M1 implementation commit: c477813, pushed to origin/migration/m0-m1-http.
Destination default branch is master. Local checks passed; GitHub Actions run list
was empty immediately after push, so remote CI is not yet verified. No merge or
deployment performed. Runtime logs have only trailing blank lines removed.

Partial M2 source tracing is saved in m2-contract-notes.md; auth and project matrix
statuses remain discovered until dependencies and executable fixtures are specified.
Remote GitHub CI was observed live: runs 48925727023 and 48925757207 for M0/M1;
check their authoritative state before reporting a remote result.

## M2 in progress: token interoperability acceptance (before implementation)

Port backend/api/auth/tokens.go token issuance (web/API/MFA/workload/OAuth2),
opaque random/hash helpers and signature-checked expired-token extraction. Match
source algorithm, key id, audiences, omitted fields and actor/scope provenance.
Use explicit HS256 only, cryptographic library HMAC verification, OS random source;
never infer account membership or permission from verified claims. Verify Go-issued
JWTs in Rust and Rust-issued JWTs in Go, with independent mutations for signatures,
algorithm, expiry/nbf and kid handling. Keep primitive verification separate from
live-user/workspace resolution. MFA verification errors/audience must match source.
Login/project APIs and metadata remain incomplete, not replaced by token helpers.


## M2 token dependency implemented (2026-12-12)

Previous turn classified as progress: source baseline, HTTP implementation and
published commits changed authoritative state. Resumption rechecked clean worktree,
source pin and live CI; previous head 9530f81 CI completed successfully (run
48925824352). No background service from that turn remained.

Added auth token primitives and Go/Rust interoperability adapter: 10 mint shapes,
60 bidirectional verification cases, 141 mutated verification cases, four hash
comparisons and 32 opaque samples passed. Two Rust boundary/security tests pass;
format, clippy, release build and the 64 HTTP regression cases pass. Raw results
and limits are in results.md and benchmarks/results. No live auth API is exposed.
Matrix now has 90 entries, with auth/authorization implementing and the token
subcomponent implemented; no complete auth/metadata/frontend claim.

Immediate next work: implement real web_refresh_token store operations against the
pinned schema, including atomic DELETE RETURNING consumption, user-wide revocation,
expiry cleanup, FK behavior and concurrent consumers on isolated PostgreSQL.
Then wire full session rotation and principal/workspace resolution through real
Connect transport; continue signup/login/project list and retained-frontend E2E.
Read auth_service.go Refresh: it consumes the token before subsequent validation,
checks stored expiry and user state, binds signed access-token workspace/subject,
verifies membership, then rotates while preserving original refresh expiry.
Known token decoder corner cases and subsecond minting must be resolved before
marking the token feature fully verified; track them alongside live API work.
