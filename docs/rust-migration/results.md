# Results (2026-12-12)

Source 746a8d401e9ecce10deec8e0069efe67660cef11; destination base 261d7f1.
Toolchain and host details: ../../benchmarks/results/environment.txt.

## M1 HTTP slice

- `cargo fmt --check`: passed (rust-fmt.log).
- `cargo clippy --locked --all-targets -- -D warnings`: passed (rust-clippy.log).
- `cargo test --locked`: passed; zero Rust unit tests. Behavioral evidence is the
  external differential harness, not this empty test count (rust-test.log).
- `cargo build --locked --release`: passed (rust-release.log).
- `python3 benchmarks/verify_http.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/bytebase-rust`:
  64 cases passed; status/body/security headers/content type/Allow match extracted
  pinned Go health + security middleware + nonembedded fallback on original Echo.
  Raw records: http-cases.json; summary: http-differential.json.
- Both SaaS modes; GET health/query string/trailing slash, HEAD, POST, OPTIONS,
  unknown route; forwarded protocol empty/https/HTTPS/http. SIGTERM, SIGINT,
  invalid configuration and port conflict checked against real Rust processes.
- The first differential run exposed HEAD content-type mismatch; fixed from Echo's
  real behavior. OPTIONS 204 and nonembedded fallback are explicitly preserved.

The Go oracle executes extracted functions, not the full server. Dev CORS,
metrics, TLS termination, embedded frontend hashes, Connect transports, metadata,
auth and jobs are not covered by M1. There is no full API or memory parity claim.
No in-flight request draining or slow-client stress claim is made.

## Full Go baseline

Build passed in ../bytebase-source with:
`go build -ldflags '-w -s' -p=16 -o /tmp/bytebase-migration-go-baseline ./backend/bin/server/main.go`.
Output: ../../benchmarks/results/go-build.log (exit 0).
`python3 benchmarks/run_go_baseline.py --binary /tmp/bytebase-migration-go-baseline`
passed on a fresh isolated PostgreSQL 16.16 cluster. Full server initialized schema
3.25.3 and returned 200/body OK at /healthz. Raw response: go-baseline.json;
startup/shutdown: go-startup.log. Server and PostgreSQL stopped and cluster deleted.
No customer/production database was accessed. No workflow, frontend or performance
baseline has been established yet. Go release flags strip symbols but this is the
source default development mode without embedded frontend; not a production build.


## M2 token dependency checkpoint

Previous checkpoint 9530f81 remote CI passed:
https://github.com/devsecopslonghn/bytebase-rust/actions/runs/48925824352.

`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
`cargo test --locked` and `cargo build --locked --release --bins --examples` passed.
Two Rust tests cover exact expiry boundary vs refresh signature extraction and MCP
refusal. Logs: m2-clippy.log, m2-tests.log and m2-release.log under benchmarks/results.

`python3 benchmarks/verify_tokens.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/token_probe`
passed 10 mint-shape comparisons, 60 bidirectional verification cases, 141 mutated
verification cases, four independent hash comparisons and 32 opaque-token samples.
Raw inputs/results: token-cases.json; summary: token-differential.json. All secrets
and account strings in this harness are synthetic fixtures. Sample uniqueness checks
are format/sanity checks, not proof of cryptographic randomness; generation uses OS
entropy and propagates its failure. Go oracle executes pinned source functions;
only package wiring and missing database-independent types/constants are adapted.
Go error text is normalized to acceptance/rejection in the token adapter: Connect
error envelopes and exact public messages remain unverified at this checkpoint.

The HTTP process regression harness still passes 64 cases after the dependency change.
This is not a login/refresh endpoint test. PostgreSQL session rotation, principal
lookup, membership, lockout, audit, authorization and retained frontend remain pending.
Known decoder/mint precision gaps are in decisions.md and the matrix; do not infer
full JWT parser parity from these fixtures. No memory/performance claim.


## M2 PostgreSQL session store checkpoint

Previous auth-token head 43be518 passed remote CI run 48926352381.
`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
`cargo test --locked` and `cargo build --locked --release --bins --examples` passed.
Logs are benchmarks/results/m2-session-{fmt,clippy,tests,release}.log. The Rust test
command still has two token tests; database evidence is the separate executable gate.

`python3 benchmarks/verify_sessions.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/session_probe`
passed 28 cases against two fresh databases loaded with the full pinned LATEST.sql.
Raw records include each response and both complete session-table snapshots in
session-cases.json; summary session-differential.json. Only database-assigned
created_us is normalized for differential equality; create verifies it lies between
request start/end and ignores caller-provided CreatedAt, matching the Go method.
Expiry microseconds, hashes, principal emails, row sets and SQLSTATE are preserved.

The Go adapter executes all six copied pinned source method bodies with the real
source qb package and PostgreSQL driver. Store construction is adapted to a small
DB/transaction owner, not a claim to have executed the complete Go Store lifecycle.
The boundary test binds the original cleanup method to a real transaction; Rust
uses the same cleanup query via delete_expired_on. Before/exactly/after NOW() proves
strict inequality. Deterministic row locking observes actual blocked backends
before releasing the lock; 16 consumers per backend yield one winner and 15 misses.
The observer clears PostgreSQL's transaction statistics snapshot before polling.

Covered: missing/consumed/expired rows, idempotent deletes, duplicate 23505, principal
FK 23503, per-user revocation isolation, email update cascade, protected principal
delete, metadata-table-unavailable 42P01, expiry cleanup row counts, and no table
effects after errors. All test processes, databases and private Unix-socket clusters
were stopped/removed. No existing/user/production database was used.

Token interoperability (10 mint/60 bidirectional/141 mutated/four hash cases) and
64 HTTP process cases also passed after the dependency change. Request cancellation,
production TLS/pool configuration, full metadata bootstrap/upgrade, refresh rotation
and its audit/Connect/retained-frontend behavior remain incomplete. This session store
subcomponent is implemented, not a completed auth milestone or full migration.


## M2 principal/membership and metadata JSON checkpoint

Previous head 27b7422 passed remote CI run 48926850940. Source pin/worktree rechecked.
`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
`cargo test --locked` (four tests), `cargo build --locked --release --bins --examples`
passed; logs m2-principal-{fmt,clippy,tests,release}.log.

`python3 benchmarks/verify_principals.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/principal_probe`
compares 40 principal/membership cases and 24 metadata JSON cases. The Go oracle
uses the actual source Store with caching disabled and recreated for every request;
only unexported auth functions are copied verbatim to make them callable. Both
backends use separately seeded full-schema databases. Successful principal shapes
and deterministic denial messages are compared exactly. Cases for underlying
storage/metadata parse failures compare rejection while retaining both raw messages;
no public transport error-envelope equivalence is claimed. All accounts/credentials
and OTP/recovery strings are synthetic, never customer data.

Coverage: all three principal types, workspace/project machine email forms, missing,
deactivated and case-dispatch behavior, direct/group/allUsers membership, SaaS,
legacy SCIM group IDs, scoped colliding group emails and composite policy resources,
malformed IAM/group/workload/user JSON, profile/MFA canonicalization, and minimal
machine-principal fields. False CEL conditions still count for membership in source;
this does not authorize any operation. Invalid unrelated user metadata poisons cold
end-user lookup like Go's all-user cache fill.

The protobuf JSON fixtures cover aliases, dropped unknown fields, enum numbers and
unknown enum strings, repeated/null/type errors, timestamp offsets/nanoseconds and
nested duplicate fields. Initial alias-duplicate discrepancy was corrected with a
descriptor-aware guard and two dedicated metadata regression tests.
`python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --check`
checks exact descriptor bytes and import manifest; artifact SHA256 and provenance in
proto/README.md. There is no Go runtime/FFI/sidecar dependency in this implementation.

Cold-cache parity is the tested scope. Cache lifetimes/invalidation, metadata pool/TLS
and deadline/cancellation, profile/license duration behavior, role/CEL authorization,
API transports/audit, live session rotation/login/project/frontend are still pending.
No full principal/auth/metadata or memory parity claim. Test services and private
PostgreSQL clusters were removed by the harness; source checkout remains unchanged.


## M2 Connect runtime evaluation checkpoint

Previous 9254b89 remote CI completed successfully (48927575924).
Candidate connectrpc 0.10.0/buffa-types 0.9.2 is tested only as a development example.
The runtime is not adopted for production Bytebase RPCs yet.

44 wire comparisons (22 requests times default/source-settings configurations):
12/22 defaults and 16/22 source-settings match. The latter has six remaining error
message discrepancies. Summary intentionally reports `candidate has known compatibility
gaps`. Full observations and explicit known differences are in connect-cases.json,
connect-summary.json and fixtures/connect-runtime-differences.json. Eight real
Connect-web scenarios (24 RPC calls) pass for JSON/binary echo, max int64 and denial.
Client package versions match pinned frontend pnpm-lock.yaml. No browser E2E claim.

Prototype aligns source payload/compression/GET/charset behavior; source settings are
isolated to this probe, including the >4 MiB/unlimited-body experiment. Runtime
version/decode/compression/deadline error text still differs. No permission/ordering
or body-data mismatch is normalized away. Reproduction commands, exact scope and
normalization/gate semantics: connect-runtime-evaluation.md.

Formatting, clippy, four Rust tests and release binaries/examples are checked in
m2-connect-{fmt,clippy,tests,release}.log. `verify_connect.py` against the release
example asserts the reviewed difference fixture, not full equality. Go protobuf's
random error-prefix whitespace is normalized only in expectations, retaining raw
messages. The candidate servers use ephemeral ports and are stopped after testing;
there are no Go runtime dependencies added to the application.


## M2 actual Logout RPC checkpoint

Previous 48ccd5d remote CI run 48928395934 passed. The Rust server now exposes actual
/bytebase.v1.AuthService/Logout when configured against existing metadata; source
remains pinned and unchanged. Full behavior/scope: logout-slice.md.

`python3 benchmarks/verify_logout.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --node /tmp/node-v22.16.0-linux-x64/bin/node --binary target/release/bytebase-rust`
compares the complete source Go app with the release Rust app on separately owned,
seeded/cloned disposable metadata. 42 HTTP requests and eight additional real
Connect-web AuthService calls pass. Response statuses/bodies/content types/repeated
cookies, refresh rows, audit counts, principal/workload actor and request metadata
are compared. Only audit latency, generated ID and created_at are nondeterministic;
raw latency is retained, row ID/time are excluded from the audit snapshot projection.

Best-effort deletion/audit failure cases use temporary table renames in both isolated
DBs, restoring them before querying side effects. Both applications return success
while preserving/losing exactly the source's rows. These are genuine DB errors,
not injected success callbacks. All fixture secrets/OTP/account strings are synthetic.
The client registry initially failed on unordered descriptors; dependency ordering
was fixed without changing source descriptors, and real AuthService clients then pass.

Formatting, clippy, six Rust tests and release bins/examples build pass; logs are
m2-logout-{fmt,clippy,tests,release}.log. The HTTP regression gate still covers health
mode. New AuditLog/ServerConfigPayload descriptors are reproducible; SHA/provenance
updated in proto/README.md. No Go runtime helper is added to the product.

Full Login/Refresh/signup/authorization/frontend and broader backend parity remain
incomplete. Logout cache/cancellation/stdout-audit/runtime configuration/transport
edge cases are explicitly pending. No memory/performance or full auth parity claim.

## M2 signed license/session policy checkpoint

Previous 95c48bc remote CI run 48929416668 passed. Full source remains pinned/unchanged.
License/session policy scope, adaptations and unresolved gaps: session-policy.md.

Release gate (74 exact Go/Rust comparisons):

```sh
python3 benchmarks/export_license_config.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --check
python3 benchmarks/verify_session_policy.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/session_policy_probe
```

Results: session-policy-summary.json and session-policy-cases.json. Oracle uses complete
source license.go bodies (package rename), original cookie/duration functions (qualifier
and deterministic cookie clock adaptation only), actual Store and separate full-schema
PostgreSQL databases. Ephemeral RSA private key stays in memory; only public fixture
key is written to a removed temp directory. Compare effective subscription fields,
feature flags, durations and serialized cookies exactly, not parser error text.

Cases include RS256/384/512, algorithm/kid/issuer/audience/nbf/expiry/binding/claim errors,
wrong signature/payload, plan fallback, scoped settings, profile aliases/fractions/
saturation/rotation/errors, simultaneous paid workspaces, malformed SYSTEM, real DB
error and cookie boundary/HTTPS/clear branches. License clock fixtures stay away from
boundaries. No cache/warm-read or full auth verification is implied.

cargo fmt --check, cargo clippy --locked --all-targets -- -D warnings, cargo test
--locked (eight tests) and cargo build --locked --release --bins --examples pass.
Logs: m2-session-policy-{fmt,clippy,tests,release}.log. Pinned plan/public-key export
matches (m2-plan-export.log); existing 64 health/security HTTP cases pass against the
release app (m2-session-policy-http.log). CI adds policy differential plus artifacts.
No performance claim or production deployment; live Refresh/Login remain pending.

## M2 CEL candidate evaluation

cel-core 0.5.1 is a development-only experiment, not an adopted authorization runtime.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release --bins --examples
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/cel_probe
cargo tree --locked --edges normal --package bytebase-rust --depth 1
```

134 comparisons: 101 equal, 33 different. 32 are source residual acceptance vs candidate
error, and one is candidate allow/source deny for timestamp string conversion under
Asia/Ho_Chi_Minh. Exact input, booleans/errors and raw diagnostics in cel-cases.json;
cel-summary.json reports parity not established. Fixed TZ per process avoids host-
timezone drift. Default gate matches the reviewed explicit discrepancy set, not full
Go/Rust equality; --observe was used only to collect the initial experiment. No error
is converted to a grant. Error-message text is retained but not equality-tested.

fmt/clippy/eight Rust tests and release bins/examples pass; logs are m2-cel-{fmt,clippy,
tests,release}.log. The normal application dependency log excludes cel-core. CI now
reproduces the candidate evaluation and uploads artifacts. Full workspace DB/CEL,
Refresh and broader authorization remain incomplete. See cel-runtime-evaluation.md
for traced source contracts, constraints and next implementation prerequisite.

## M2 checked partial CEL and conditional workspace discovery

49e1316 CI run 48930818014 completed successfully. Source remains pinned and clean.

Release `iam_condition_probe` against real common.EvalBindingCondition: 2488/2488
outcomes match, with no allowed discrepancy fixture. Inputs: 622 expressions across
UTC, Asia/Ho_Chi_Minh, America/New_York and Europe/London. cel-partial-summary.json,
cel-partial-cases.json retain exact bool/error classification plus raw error text.
Source diagnostics are not equal-text assertions. Original upstream cel_probe remains
101/134 equality with the same explicit 33 reviewed differences.

Release `workspace_probe` against actual cache-disabled/new Go Store: 47 cases pass.
workspace-summary.json and workspace-cases.json compare IDs/payloads/order/dedup/selection
exactly, and errors by classification retaining raw text. Two isolated full source
schemas exercise direct/group/legacy/allUsers, false/unknown/error CEL, deleted scope,
same-email groups in two workspaces and target-only mutation, malformed bindings/
payloads/groups and a real table-unavailable failure. No reference SQL body is copied
or changed; oracle directly calls source Store.FindWorkspace/ListWorkspacesByEmail.

Commands and full scope/limits: partial-cel-workspace.md. Final gates: cargo fmt --all
--check; cargo clippy --locked --all-targets -- -D warnings; cargo test --locked
--workspace (nine app tests, 331 fork tests, 27 executable doctests; two unchanged
upstream illustrative doctests ignored); cargo build --locked --release --bins
--examples. Logs: m2-workspace-{fmt,clippy,tests,release}.log. Logos callback/priority
attributes require one narrowly scoped clippy duplicated_attributes allowance on the
Token enum, since its regex alternatives deliberately share callbacks and priorities.
No regex alternative or test is removed to silence this macro lint.

WorkspacePayload descriptor export matches SHA256 recorded in proto/README.md;
source-fork patch provenance check passes (m2-cel-fork-provenance.log). Existing
40 principal + 24 metadata JSON cases and 64 HTTP regressions pass against release
probes/app. No Go runtime helper, metadata migration, public Refresh or performance
claim; parser resource/cancellation boundaries and full CEL conformance remain open.

## M2 actual Refresh and selected parser resource boundaries

Previous d8c236b remote CI 48932195902 passed. Source stays pinned and unchanged.

Release full-app command:

```sh
python3 benchmarks/verify_refresh.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --node /tmp/node-v22.16.0-linux-x64/bin/node --binary target/release/bytebase-rust
```

105 comparison records and 12 additional source-version Connect-web calls pass with
four reviewed parser error-text differences. The oracle is the complete source app
with --ha disabling metadata caches, fresh initialized metadata cloned into an isolated
Rust DB. refresh-summary.json, refresh-cases.json, refresh-web-cases.json and raw logs
retain statuses/envelopes, issued tokens/cookies, session state and concurrency evidence.
The gate verifies generated signatures/claim/time ranges, opaque shape and DB hashes
before normalizing random/time values. It checks absolute expiry, one-shot consume,
subject/workspace/condition/deletion failures, genuine SQL/constraint failures, zero
Refresh audit rows, replay, a sixteen-way race, and deterministic cancellation under
an observed row lock. Full details and timing limits: refresh-slice.md.

Malformed profile/binding metadata each produces two codec diagnostic differences.
Their exact reviewed message shapes live in fixtures/refresh-diagnostic-differences.json;
only source proto-prefix space/NBSP nondeterminism is normalized in fixture matching.
Raw messages remain. Codes/status/state/cookies are not relaxed. Summary intentionally
says `passed with reviewed parser diagnostic differences`, not universal protocol parity.

Parser resource command:

```sh
python3 benchmarks/verify_cel_limits.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/iam_condition_probe
```

32/32 outcomes equal: independent processes cover accepted/rejected source nesting/
AST boundaries, long balanced logical/unary chains, and one-MiB ASCII/multibyte
codepoint caps. Expression hashes/sizes and bounded raw diagnostics are retained in
cel-limits-cases.json; crashes or observation timeout fail the gate. This is selected
resource shape coverage, not a full CEL complexity/conformance guarantee.

cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings, cargo test
--locked --workspace (nine app, 331 fork, 27 executable doctests; two upstream
illustrative doctests ignored), and release bins/examples pass. Logs: m2-refresh-
{fmt,clippy,tests,release}.log. Full-app Logout still passes 42 requests and eight
Connect-web calls (m2-refresh-logout-regression.log). Expanded checked CEL, actual
workspace reads, principal/protojson, signed policy and HTTP regressions plus fork/
descriptor provenance are recorded under m2-refresh-*.log and their existing JSON
artifacts. Services/temporary metadata are removed by harness finalizers.

No memory/latency improvement, warm-cache/full TLS/config, browser flow, Login/signup
or full-auth completion claim. Broader timeout/body/protocol/cancel race windows and
four diagnostic gaps remain open; goal remains ACTIVE.

## M2 password credential stage and atomic login-attempt dependency

Previous 8ee992e remote CI run 48934267426 completed successfully. Source pinned/clean.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/verify_credentials.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/credential_probe
```

123 records pass (credential-summary.json, credential-cases.json), using original
getAndVerifyUser/lockout helper bodies and actual Go Store on separate full-schema
PostgreSQL DBs. One frozen-time boundary adapter runs unchanged login_attempt.go
bodies within an explicit transaction; normal operations use actual Store. No account,
password or policy success is injected. All values/user shapes/counters match exactly;
raw SQL errors are retained and compare classification. Separate DB last-attempt
clocks are excluded only across DBs; unchanged/fixed/rolling invariants are asserted
within each backend, so refusal/expiry behavior is not normalized away.

Bcrypt empty/NUL/UTF8/binary/71/72-byte fixtures, wrong/100-byte passwords, framing/cost/
salt/hash-tail mutations and two-way cost-10 generation are covered. The source accepts
historical framing the crate verifier rejected; the Rust crypto-core adapter closes
those observed differences. Go source notices retained. Email/identity byte caps and
normalization, five-slot lockout including unknown accounts, per-kind collisions,
strict DB boundary, quiet vs fixed windows, stale-only purge and twenty contenders
(exactly five grants) pass. Locked-row variant confirms pg_stat_activity blocking
before release. Trigger/sequence fixtures prove one-failure clear retry and persistent
best-effort failure; missing table proves structural guard precedes DB access and
real claim errors propagate. Full details/limits: password-credentials.md.

Formatting, strict clippy, eleven app tests, 331 fork tests, 27 executable doctests and
release bins/examples pass; two unchanged illustrative upstream doctests remain ignored.
Logs: m2-credentials-{fmt,clippy,tests,release}.log. Principal regression still covers
40 membership plus 24 metadata JSON cases; full-app Refresh regression preserves
105 records + 12 Connect-web calls and its four already reviewed diagnostic differences.
No new public Login API, full authentication, timing/performance or warm-cache claim.

## M2 MFA completion credential checkpoint

`cargo fmt --all --check`, strict locked clippy, locked workspace tests and locked
release bins/examples pass. Logs: m2-mfa-{fmt,clippy,tests,release}.log. Thirteen app
tests, 331 fork tests and 27 executable doctests pass; two supplied illustrative
upstream doctests remain ignored. Two new focused tests assert RFC SHA1 OTP/neighbor
windows/Unicode input and rejection of concatenated padded secrets using the actual
matching code for their concatenation, rather than an arbitrary wrong code.

`python3 benchmarks/verify_mfa.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/mfa_probe`
passes 214 comparisons on separate full metadata schemas. Source oracle retains
original completeMFALogin/challenge/token-method/lockout helper bodies and actual
Store reads/updates. Fixed/pre-epoch/period OTPs, 40 padded/unpadded decoded secret
lengths, source base32/whitespace/optional presence, signed subject, token admission,
login-method provenance/fallback, five guesses across fresh tokens and selective clear
all match. Real recovery updates, empty/duplicate entries, pending-field removal,
other-field/account preservation, sequential replay, SQL exception/no-row rollback,
first clear failure/retry and persistent best-effort clear are observed.

The overlap gate holds the principal row until two actual recovery UPDATEs wait on
PostgreSQL locks. It uses independent cold Go Stores and the real Rust credential
service; both return two successes for the same code, then refuse sequential replay.
This reproduces source Login's read/replace race, not single-spend protection. The
observer follows waiting UPDATE statements because a second waiter can queue behind
the first rather than directly behind the lock holder. Raw record retains count two,
both user results and final metadata. No production schema/credential was used.

Raw cases/summary: mfa-{cases,summary}.json; synthetic failure logs: mfa-differential.log.
Only separate database wall-clock last-attempt times are omitted across schemas;
principal state, counter/kind/identity and returned results match exactly. Guard-order
checks with the attempt table absent compare original/Rust errors exactly. Existing
password gate still passes 123 records; principal/protoJSON regression passes 40+24.
Shared-reads regression logs: m2-mfa-{credential,principal}-regression.log. Full Login
wire/license challenge issuance, warm caches, general user/MFA APIs, broader JWT/parser/
deadline/resource/performance parity remain unverified. No public Login was exposed.

## M2 Login workspace-selection checkpoint

Credential head 80ce5e7 remote CI 48935366698 completed successfully; MFA head be229e5
remote run 48936486104 is being observed. Formatting, strict clippy, thirteen app
+ 331 fork tests, 27 executable doctests and release bins/examples pass locally; two
supplied upstream illustrative doctests remain ignored. Logs: m2-login-workspace-
{fmt,clippy,tests,release}.log.

`python3 benchmarks/verify_login_workspace.py --source ../bytebase-source --go /home/longhn0710/.local/share/bytebase-toolchains/go/bin/go --binary target/release/examples/login_workspace_probe`
passes 55 records against the original resolveWorkspaceForLogin helper and actual
Go Store on isolated full metadata schemas. Includes preferred/last/oldest precedence,
real conditional/group/allUsers membership and fallback, SaaS distinction, direct SA
ownership/no-trim/simple-case lookup and missing/deleted/unsupported principal cases,
three composed real password/key->selection cases, genuine missing-table errors and
independence between the end-user/policy and SA-table branches. Before/after metadata
snapshots prove no selection writes; empty membership remains empty for real provisioning.

54 result records compare exactly. One selected malformed workspace payload compares
the shared error class/prefix, preserving raw differing Go protojson vs Rust serde
messages. Ineligible malformed payload is not decoded in either backend. No workspace,
permission or state difference is normalized. Raw cases/summary/logs are login-workspace-*;
full scope: login-workspace.md. Password regression after extracting source simple
lowercase still passes 123 cases (m2-login-workspace-credential-regression.log).
No public Login, provisioning, equal-created-time ordering or full API parity claim.

### Workspace creation, 2026-12-12

From the destination root with cargo on PATH, using the pinned Go checkout:

```sh
GO=$HOME/.local/share/bytebase-toolchains/go/bin/go
python3 benchmarks/export_workspace_defaults.py --source ../bytebase-source --go "$GO" --check
cargo fmt --all --check
cargo build --locked --release --bins --examples
python3 benchmarks/verify_workspace_creation.py --source ../bytebase-source --go "$GO" --binary target/release/examples/workspace_create_probe
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
```

The exported defaults matched byte for byte. All 30 comparisons passed on disposable PostgreSQL.
Both databases started with the same synthetic server_config which was checked after every case.
AFTER INSERT traces compare committed write order. Faults at each table, individual settings and
policies, duplicate keys, invalid additional Timestamp and a deferred commit failure preserve the
pre-call snapshots. Both competing inserts were observed blocked before release, with one winner
and one unique constraint error. Go's variable space after proto: is normalized in that diagnostic.
DB clocks are excluded across databases and checked for transaction consistency within each.
See benchmarks/results/workspace-create-{cases,summary}.json and m2-workspace-create-*.log.
Coverage excludes connection loss at commit, arbitrary malformed protobuf messages and public Login.

### Login workspace provisioning, 2026-12-12

```sh
GO=$HOME/.local/share/bytebase-toolchains/go/bin/go
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/verify_login_provision.py --source ../bytebase-source --go "$GO"
python3 benchmarks/verify_login_workspace.py --source ../bytebase-source --go "$GO" --binary target/release/examples/login_workspace_probe
```

The Go adapter extracts Login after authentication through the line before setAuditWorkspaceID,
using the original helper bodies and actual Store. Both adapters receive an authenticated
principal and parsed preference. The probes use synthetic configuration only. The 24 cases
cover web and deactivation precedence, self-hosted and SaaS provisioning, admin preservation,
conditional grants, valid and invalid SMTP config, Gemini, rollback and competing first and
subsequent IAM writers. Two independent processes per database wait on the source advisory
key before release. Each must return the singleton and the final binding must contain both
emails in lock order. The other cases compare errors, IDs, workspace, settings, policies,
projects and server configuration modulo newly generated IDs and DB clocks. Rejections
and existing member lookups also check unchanged snapshots with clocks. See
benchmarks/results/login-provision-* and m2-login-provision-*.

The probes use cold Go stores. Cache invalidation, log text, invitations arriving between
the two lookups, and races that create multiple distinct new workspaces remain unverified.
This stage does not expose Login or issue tokens. Public request validation, authentication
dispatch, audit, restrictions, MFA challenge and finalization still require integration.

### Login restriction and MFA challenge stage, 2026-12-12

```sh
GO=$HOME/.local/share/bytebase-toolchains/go/bin/go
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/verify_login_policy.py --source ../bytebase-source --go "$GO" --binary target/release/examples/login_workspace_probe
python3 benchmarks/verify_session_policy.py --source ../bytebase-source --go "$GO" --binary target/release/examples/session_policy_probe
```

85 release cases compare the source post-auth permission and MFA challenge functions
with Rust. The Go executable uses the pinned license implementation and plan file, a
temporary RSA fixture key, the real Store, and source token generation. Separate
disposable databases exercise free, team, enterprise, expired, missing and invalid
licenses. Tests cover password and email code precedence, IDP, MFA completion, SaaS,
reserved machine addresses, exact domain suffixes, OTP presence and missing settings.
For five challenges on each side, verify HS256 signatures, header, subject, audience,
method, issuance window and lifetime (allowing the source's two clock reads to cross
a whole second). Raw synthetic JWTs are in benchmarks/results/login-policy-cases.json.

Three parser errors compare code and wrapper prefix. Inner JSON diagnostics differ for
invalid deployment EMAIL_CONFIG, a malformed profile boolean and a malformed SMTP
port. Other responses compare field values. This does not verify a public RPC, real
IDP or email code authentication, warm cache behavior or profile updates.

### Login token issuance and reset decisions, 2026-12-12

Reran the Login policy commands above with the expanded release probe. The 111
cases include the earlier 85 plus 26 signed access tokens. Verify HS256 signature,
key ID, workspace, audience, subject and issued/expiration times against the expected
123-second licensed or one-hour default/API duration. The test uses authenticated
method and principal inputs. MFA completion here assumes the method has already
been recovered from a verified temporary token.

The first-login threshold counts pending invitations and deduplicates case variants
and group emails. Tests exercise group ID, email, legacy ID, cross-workspace isolation,
allUsers, deleted principals, broken metadata, nil profile setting after MFA, zero
rotation, creation-time fallback and last-change override. Source count/reload errors
log and return false for the reset flag. The access token and reset flag precede
session cookies and profile updates, which are still pending.

### Finalize Login, 2026-12-12

```sh
GO=$HOME/.local/share/bytebase-toolchains/go/bin/go
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/verify_login_finalize.py --source ../bytebase-source --go "$GO" --binary target/release/examples/login_workspace_probe
```

12 cases compare the pinned finalizeLogin and issueSessionCookies bodies with
real IAM, license, token and store dependencies against SessionPolicy::finalize_login.
See benchmarks/results/login-finalize-cases.json. Each adapter receives an authenticated
snapshot and a synthetic access token. Verify returned protojson fields, group order
and duplicate handling, context versus selected workspace, profile state before
and after the update, CLI and service-account behavior, and HTTP/HTTPS cookie
attributes, random token length, digest and expiry bounds on disposable PostgreSQL.
A refresh insert failure prevents profile writes. A missing principal or failed
profile UPDATE still permits a successful login. Two malformed group payloads
compare error code and prefix because the parser diagnostics differ. Conversion
fails after the committed profile and any web session insert. Those rows remain.
This stage alone does not verify the public HTTP handler or its audit records.

Release regressions from a temporary output directory with benchmarks/fixtures
and benchmarks/connect-web-client linked to this checkout, using the same Go
path and absolute checkout, source and release binary paths:

```sh
python3 benchmarks/verify_refresh.py --source ../bytebase-source --go "$GO" --node /tmp/node-v22.16.0-linux-x64/bin/node --binary target/release/bytebase-rust
python3 benchmarks/verify_mfa.py --source ../bytebase-source --go "$GO" --binary target/release/examples/mfa_probe
for name in login_policy login_provision login_workspace; do
  python3 "benchmarks/verify_$name.py" --source ../bytebase-source --go "$GO" --binary target/release/examples/login_workspace_probe
done
```

### Password and MFA Login handler integration, 2026-12-12

```sh
GO=$HOME/.local/share/bytebase-toolchains/go/bin/go
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/verify_login.py --source ../bytebase-source --go "$GO" --binary target/release/examples/login_probe
```

29 calls against the pinned full Go app with HA enabled and the Rust handler
via a JSON-lines adapter. The verifier can reuse the same locally built Go
binary via --go-binary. It bootstraps a disposable metadata DB with the real Go
migrator and clones its schema and fixtures into an isolated second DB. Explicit
and omitted hints, missing and deleted workspaces, lockout, CLI, web, deactivation,
service accounts, joining the singleton, OTP, recovery and replay, and a failing
audit writer are covered. Compare response data, status mapping, login attempt
counts, profiles, MFA state, IAM, signed access claims, refresh hashes and expiry,
and audit payloads. Parse nested audit JSON before comparing, verify the absence
of submitted secrets, and bound latency and new login timestamps by the call.
Fixtures use synthetic credentials only. The Rust adapter bypasses the RPC codec,
validation and middleware. Public transport, existing bearer identity, IDP,
email code, audit streaming, SaaS integration and browser flows remain open.

### Email code Login and onboarding, 2026-12-12

Extended verify_login.py and reran the handler integration commands above with
the same pinned Go server build. The new path receives synthetic email codes
seeded in a disposable DB. It tests expiry and purpose isolation, syntax,
lockout, password conflict, admission with and without email settings, consumed
code replay, disabled and deleted users, existing accounts, anonymous
onboarding, preserved invitations and recovery from a principal INSERT fault.
The code store SELECT fault compares error response only. The remaining calls
compare code rows, attempts, user state, IAM, audit, session effects and response.
New account hashes use independent random inputs and salts. Check their bcrypt
version, cost, length and inequality. No mail delivery or concurrent single-use
guarantee is claimed. See decisions.md for conditional delete semantics.

### Identity provider store and login selection

Ran python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source --check
and python3 benchmarks/verify_idp.py --source ../bytebase-source --binary target/release/examples/idp_probe
with the pinned Go toolchain. All 42 cases passed on disposable databases,
including synthetic OAuth2, OIDC and LDAP settings, malformed reads, partial
updates, lookup scope and SaaS fallback. See benchmarks/results/idp-store-*.
Repeated verify_{principals,session_policy,login_policy,login_provision}.py
with release probes (40 membership + 24 metadata, 74 session, 111 policy
including three known parser diagnostics, 24 provisioning). See m2-idp-*
for output including cargo fmt --all --check, cargo clippy --locked --all-targets
-- -D warnings, cargo test --locked --workspace (371 passed) and cargo build
--locked --release --bins --examples. Public responses and external sign-in
were outside this store comparison.

### Authentication information and OIDC discovery

Ran python3 benchmarks/verify_auth_info.py --source ../bytebase-source --binary
target/release/examples/login_probe with --go-binary pointing to the pinned
release oracle built for verify_login.py. Omit that flag to rebuild from source.
The Go HTTP server ran with --ha against isolated PostgreSQL. The Rust handler
used the cloned database. The probe removes omitted proto3 defaults for JSON
comparison. Secrets in synthetic OAuth, LDAP and OIDC fixtures must stay hidden.
The local issuer counts requests and verifies the JSON request content type.
Of 28 cases, 27 matched. The remaining abrupt-close case preserved the client
ID but omitted the endpoint on Rust when a TLS response had neither explicit
length nor clean TLS shutdown. Both implementations accepted the framed
self-signed fixture only with the provider opt-in. Eight concurrent requests
produced one lookup per implementation. The slow fixture exercised the
three-second deadline. Cache unit coverage includes TTL and eviction.
See benchmarks/results/auth-info-{cases,summary}.json. No external IDP was used.
Repeated verify_login.py with the same binaries (54 passed). This evidence
covers self-hosted handler behavior. Public Connect and SaaS remain open.
Cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (372 passed, two ignored) and cargo build
--locked --release --bins --examples passed. See m2-auth-info-*.

### Public GetAuthenticationInfo on Rust HTTP

This replaces the handler probe evidence above. Ran the following from the
Rust repository with the pinned Go toolchain and Node 22.16.0 on PATH.

```bash
python3 benchmarks/export_auth_descriptors.py --source ../bytebase-source --check
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
npm --prefix benchmarks/connect-web-client ci --ignore-scripts --no-audit --no-fund
python3 benchmarks/verify_auth_info.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
python3 benchmarks/verify_logout.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
python3 benchmarks/verify_refresh.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
python3 benchmarks/verify_login.py --source ../bytebase-source --binary target/release/examples/login_probe
```

Local runs reused the installed locked JS packages and the pinned Go server
via --go-binary for auth info and Login. Omitting the flag rebuilds it.
All Cargo gates passed (372 tests passed, two ignored). See m2-auth-wire-*
in benchmarks/results. The release HTTP server matched 54 of 60 scenarios
including all 17 REST cases, four SaaS cases, binary bytes and gzip handling.
Five malformed payloads returned the same HTTP 400 and invalid_argument with
different diagnostics, pinned in benchmarks/fixtures/auth-info-diagnostics.json.
The abrupt-close TLS difference remains. The oracle and Rust each received
eight additional connect-web calls (JSON and binary) using the full pinned
service registry. All matched. See auth-info-{cases,summary,web}.json.
Neither self-hosted database acquired an audit row for these requests.
The suite covers anonymous requests and excludes UI mounting, full credential
interception and untested edge cases such as non-UTF8 query parameters.
Regressions passed for Logout (42 plus 8 web), Refresh (105 plus 12 web,
four reviewed parser differences) and the Login handler (54).

### Login over Connect, including optional callers

Ran the same Cargo gates and descriptor drift check as GetAuthenticationInfo
with the extended auth descriptors. All passed, 373 tests passed and two
were ignored. Replaced the example probe with the real release server.

```bash
python3 benchmarks/verify_login.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
python3 benchmarks/verify_auth_info.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
python3 benchmarks/verify_logout.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
python3 benchmarks/verify_refresh.py --source ../bytebase-source --binary target/release/bytebase-rust --node node
```

The first two commands locally reused the pinned Go executable via --go-binary.
See benchmarks/results/login-core-{cases,summary,web}.json and m2-login-wire-*.
All 79 Login comparisons passed on separate PostgreSQL databases. Compared
validation detail bytes and debug JSON, absence of audit and attempts on invalid
inputs, authenticated and anonymous audit identity, redaction, credentials,
provisioning, returned user snapshots, token signatures, cookies and sessions.
JSON and binary connect-web each executed against both servers. All four flows
(24 calls) fetched sign-in info, logged in, rotated cookies, logged out,
verified revocation and rejected an oversized password. No browser UI was mounted.
Logout matched 42 plus 8 web calls. Refresh ran 105 plus 12 web calls with
four known parser diagnostics. GetAuthenticationInfo reproduced the same
six reviewed differences across 60 scenarios and passed all 16 web calls.

Provider cases cover malformed and absent IDs, precedence, missing external
URL and missing or wrong provider context. Configured provider exchange/bind
remains unimplemented. No positive provider sign-in is claimed. REST Login,
deployment URL override, audit streaming, full middleware and cancellation
remain open.

### REST session methods

Ran python3 benchmarks/export_auth_descriptors.py --source ../bytebase-source --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (375 passed, two ignored) and cargo build
--locked --release --bins --examples. All passed. See m2-auth-rest-*.

Repeated verify_login.py and verify_auth_info.py with the same release HTTP
commands as the Connect Login milestone, including the pinned Go binary and
Node 22.16.0. The existing workflow runs these comparison scripts.
31 REST scenarios passed the response and database assertions in addition to
79 Connect Login cases and 24 connect-web calls. See login-core-rest.json and
login-core-summary.json. Covered strict parsing, aliases, duplicate fields,
nested context conflicts, validation details, malformed authorization,
workspace resolution, login denial, CLI tokens, web cookies, refresh rotation,
replay and revocation after logout. Go's randomized space immediately after
the proto error prefix is normalized. The client user agent differs in audit
records as documented in decisions.md. Both observed values are asserted.
The info regression retained 54 matches, five parser differences and one TLS
difference, plus 16 matching web calls. Full frontend mounting remains open.

## OAuth2 Login

Run the commands in .github/workflows/verify.yml with reference-source set to
the pinned checkout. Locally verify_oauth_login.py and verify_login.py reused
the pinned Go server via --go-binary. Both used the release Rust binary, separate
PostgreSQL databases and the real Go server in HA mode. The OAuth2 harness
used a loopback issuer for 22 passing comparisons. It checks callback and
client credentials, nested fields, denied exchanges, membership and signup,
the 20-user limit, database errors, audit redaction and resulting sessions.
See benchmarks/results/oauth-login-{cases,summary}.json. No live provider,
GitHub email fallback or paid scoped signup was exercised. FREE rejection
and global SaaS signup were exercised.

Regression runs passed for verify_login.py (79 Connect, 31 REST and 24 web
calls), verify_login_policy.py (111, including three parser diagnostics),
verify_login_provision.py (24), verify_login_workspace.py (55),
verify_credentials.py (123), verify_principals.py (40 plus 24 metadata cases)
and verify_idp.py (42). Previously recorded parser and REST audit differences
still apply. Cargo fmt --all --check, clippy --locked --all-targets -- -D warnings,
test --locked --workspace (375 passed, two ignored) and build --locked --release
--bins --examples passed. See benchmarks/results/m2-oauth-login-*.log.

## OIDC Login

Run python3 benchmarks/verify_oidc_login.py --source reference-source --binary
target/release/bytebase-rust with Node 22 on PATH. The local run reused
the pinned Go server via --go-binary. All 33 comparisons passed against
the full Go app and isolated PostgreSQL fixtures. The loopback issuer used
ephemeral Node crypto keys for RS256/384/512, PS256/384/512 and ES256/384/512.
Checked discovery and endpoint order, invalid issuer, audience, signature,
algorithm and key ID, missing token, nbf leeway, token expiry, JSON and
signed UserInfo, a JWKS retry, unavailable UserInfo, group changes and audit.
The two time errors compare rejection categories after verifying the audit
message equals the response. Go includes timestamp details that Rust omits.
See benchmarks/results/oidc-login-{cases,summary}.json for both observations.

The fault cases verify no new session and retention of a committed group
update if a later update fails. Exercises include nested arrays encoded as
strings, absent and empty claims, retained owners and untouched SCIM groups.
See decisions.md for deliberate subject checks and unverified behavior.

Repeated verify_oauth_login.py (22) and verify_login.py (79 Connect, 31
REST, 24 web calls) with the same local binaries. Previous REST audit
differences remain. Cargo fmt --all --check, clippy --locked --all-targets
-- -D warnings, test --locked --workspace (377 passed, two ignored) and
build --locked --release --bins --examples passed. See
benchmarks/results/m2-oidc-login-*.log.

## LDAP Login

Run python3 benchmarks/verify_ldap_login.py --source reference-source --binary
target/release/bytebase-rust. The local comparison reused the pinned server
via --go-binary. All 28 cases passed against the full Go server, Rust release
server and a loopback directory using actual LDAP messages. Checked bind and
search ordering, filter escaping, zero and multiple results, missing mapping,
empty password, domain fallback, rejected credentials, directory failures,
five-attempt lockout, isolation by provider and username case, expiry, reset,
web sessions, audit, and SaaS creation with valid and invalid phone numbers.
StartTLS and LDAPS each reject the untrusted certificate by default, then
succeed when the stored setting explicitly permits it. Those two rejection
cases check both diagnostics independently, including their audit copies.
See benchmarks/results/ldap-login-{cases,summary}.json and decisions.md.

Repeated verify_login.py (79 Connect, 31 REST, 24 web calls),
verify_oauth_login.py (22), verify_oidc_login.py (33), and verify_auth_info.py
(54 of 60 matched, the same five parser and one abrupt TLS close differences,
16 web calls). The recorded REST audit difference remains. Cargo fmt --all
--check, clippy --locked --all-targets -- -D warnings, test --locked --workspace
(378 passed, two ignored) and build --locked --release --bins --examples passed.
See benchmarks/results/m2-ldap-login-*.log.

## Signup

Regenerate and check with python3 benchmarks/export_auth_descriptors.py
--source reference-source, then repeat with --check. Run python3
benchmarks/verify_signup.py --source reference-source --binary
target/release/bytebase-rust after the workflow's Node install. Local runs
reused the pinned Go binary with --go-binary. Compared real servers on
separate PostgreSQL databases. All 39 Signup cases passed, including
SaaS rejection, existing and deleted accounts, limits, invitation, first
workspace, subsequent credential checks, and independent failures writing
membership, principal and refresh token. First workspace creation initially
missed Rust audit. The response-based fallback now matches Go. REST checks
assert the known user-agent difference. No signed paid-plan configuration
was exercised. Password policy ordering has separate Rust unit coverage.

The connect-web harness made 24 calls across four JSON and binary flows,
including refresh, logout and rejected reuse. See benchmarks/results/signup-*.json.
Repeated verify_login.py (79 Connect, 31 REST, 24 web calls) and the OAuth2,
OIDC and LDAP comparisons (22, 33 and 28). Existing diagnostic differences
remain. See benchmarks/results/m2-signup-*.log for regressions, descriptor
digest, cargo fmt --all --check, clippy --locked --all-targets -- -D warnings,
test --locked --workspace (379 passed, two ignored) and build --locked
--release --bins --examples.

## SwitchWorkspace

Ran python3 benchmarks/verify_switch.py --source ../bytebase-source --binary
target/release/bytebase-rust with a reused pinned Go binary via --go-binary.
The full Go app in HA mode and release Rust used isolated PostgreSQL fixtures.
See benchmarks/results/switch-{cases,summary,web}.json. All 100 comparisons
passed across both deployments, including validation, MCP rejection, source
and target membership, signed MFA continuation, profile writes, owner and
expiry handling, and injected storage faults. Four concurrent requests per
deployment per server yielded one 200 and three 401 responses. Eight browser
flows passed 64 JSON and protobuf calls including rotation, reuse and logout.
Paid-plan initial MFA challenge and internal delegated MCP transport remain
unverified. No audit streaming coverage.

See benchmarks/results/m2-switch-*.log for format, strict Clippy, locked
workspace tests (379 passed, two ignored), release builds, descriptor check
and Login, Signup, Logout, Refresh, token and MFA regressions. Existing REST
audit agent, four Refresh parser diagnostics and overlapping MFA recovery
observations remain documented exceptions.

## Workload identity policies

Ran python3 benchmarks/verify_wif_policy.py --source ../bytebase-source
--binary target/release/examples/wif_probe. A temporary Go test overlay
invoked pinned package functions for 1,386 cases, with 176 positive subject
matches. All results agreed. The source package also passed go test
./backend/plugin/idp/wif. See benchmarks/results/m2-wif-policy-*.log for
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (381 passed, two ignored), cargo build
--locked --release --bins --examples and the comparison. This covers
post-verification policy only.

## Signed workload tokens

Ran python3 benchmarks/verify_wif_token.py --source ../bytebase-source
--binary target/release/examples/wif_token_probe. Temporary Go overlay
seeded the package JWKS cache and called ValidateToken. Of 63 fixtures,
10 returned identical issuer and subject and 53 were rejected on both sides.
Covered RS256, ES256, disallowed RS512, malformed tokens, key ID selection,
numeric dates, audiences and multibyte subjects at 1,024 and 1,025 bytes.
Diagnostic text and remote fetching were outside this check. Repeated
verify_wif_policy.py with all 1,386 passing. See m2-wif-token-*.log under
benchmarks/results for the same Cargo gates as the policy slice (381 tests
passed and two ignored) and comparison output.

## Workload key retrieval

Ran go test -count=1 -v -run '^TestFetchJWKS' ./backend/plugin/idp/wif
in the pinned checkout (10 tests) and the same Cargo gates as signed tokens
(384 passed, two ignored). See benchmarks/results/m2-wif-keys-*.log. Rust
tests inject a downloader to exercise shared cache entries, expiry, rejected
URLs, invalid key retries and mixed sets. The initial URL assertion omitted
the canonical root slash. Corrected it and reran all gates. Repeated the
63 signed-token comparisons. Live issuer networking remains unverified.

## ExchangeToken

Ran python3 benchmarks/verify_exchange.py --source ../bytebase-source
--binary target/release/bytebase-rust with --go-binary pointing to the
pinned HA build. All 54 self-hosted and SaaS Connect and REST admission,
validation, disabled account, URL restriction and audit cases passed after
matching compact-token and algorithm errors and correcting the uppercase
email fixture. See benchmarks/results/exchange-{cases,summary}.json.

Ran python3 benchmarks/verify_exchange_cached.py --source ../bytebase-source
with --go-binary pointing to the pinned build with the wif_cache.go overlay.
The default command builds that overlay automatically. The Rust test server
is compiled by cargo test --locked --lib --no-run. The harness starts the
ignored fixture explicitly. Both servers used identical ephemeral public
keys with isolated PostgreSQL. All 28 Connect and REST comparisons passed
including eight successful exchanges with signature, expiry, identity and
redaction checks. See exchange-cached.json. REST audit agents retain the
known gateway difference. No live issuer, audit streaming or exhaustive
malformed JWT diagnostic coverage.

See benchmarks/results/m2-exchange-*.log for pinned descriptor export,
format, strict Clippy, locked workspace tests (384 passed and three ignored
including the separately launched fixture), release build, 33 OIDC Login
and 100 SwitchWorkspace cases plus 64 browser calls.

## ResetPassword

Ran python3 benchmarks/verify_reset.py --source ../bytebase-source --binary
target/release/bytebase-rust with --go-binary pointing to the pinned Go
HA build. All 48 self-hosted and SaaS cases passed. Tested validation,
purpose isolation, expiration, attempts, replay, missing account, password
policy, redaction, authenticated callers, password storage and revocation
faults. Verified new passwords through subsequent self-hosted Login.
The replay comparison checks the preceding login timestamp before replacing
it with a marker. REST retains the reviewed audit agent difference.
Concurrent redemption and paid-plan policy were outside this run.

See benchmarks/results/reset-{cases,summary}.json and m2-reset-*.log.
Repeated descriptor check, format, strict Clippy, locked workspace tests
(384 passed, three ignored), release builds, Login (79 Connect, 31 REST,
24 browser calls) and Signup (39 cases and 24 browser calls).

## RequestPasswordReset and SendEmailLoginCode

Ran python3 benchmarks/verify_mail.py --source ../bytebase-source --binary
target/release/bytebase-rust with --go-binary pointing at the pinned Go
HA build. See benchmarks/results/mail-{cases,summary}.json. Across SaaS
and self-hosted deployments, each server handled 72 send requests in 66
cases and delivered 23 messages to loopback only. Compared envelopes,
headers, UTF-8 bodies, code hashes, lifetimes, attempts, audit and responses.
Redeemed delivered codes through Login and ResetPassword. Four concurrent
login requests yielded one delivery per deployment. Covered cooldown,
budget exhaustion and renewal, silent failures, conditional cleanup,
sender construction errors, HELO fallback, STARTTLS with LOGIN, implicit
TLS with PLAIN, and CRAM-MD5. Used ephemeral test certificates. REST audit
agent and upstream SMTP failure text are normalized. No external mail sent.

See benchmarks/results/m2-mail-*.log for descriptor export, formatting,
strict Clippy, locked workspace tests (384 passed, three ignored), release
build and regressions for ResetPassword (48), Login (79 Connect, 31 REST,
24 browser calls). The cached-key ExchangeToken test is launched separately
by CI. No general-purpose mailer parity claim.

## GetActuatorInfo

Ran python3 benchmarks/verify_actuator.py --source ../bytebase-source
--binary target/release/bytebase-rust with --go-binary pointing to the
pinned HA binary. Compared 36 cases and eight Connect Web JSON and protobuf
calls. See benchmarks/results/actuator-{cases,web,summary}.json. Matched
session rejection, service accounts, cookie admission, group count and
workspace isolation, nine unlicensed features in order, instance counts,
legacy and archived projects, sample rows, AI and MCP settings including
unknown numbers, deployment URL override, VCS snapshots and absent profile.
Checked the request time interval for lastActiveTime. Paid licenses, replica
churn, embedded PostgreSQL and configured SaaS samples remain unverified.

See benchmarks/results/m2-actuator-*.log for both descriptor exports, format,
strict Clippy, locked workspace tests (384 passed, three ignored), release
builds, Login (79 Connect, 31 REST, 24 browser calls) and GetAuthenticationInfo
(54 matches, six previously reviewed differences and 16 browser calls).

### Project list storage and projection

Ran python3 benchmarks/export_metadata_descriptors.py --source ../bytebase-source
and python3 benchmarks/verify_project_list.py --source ../bytebase-source
--go-binary /tmp/tmp.RAcosBCc1M/go --binary target/release/bytebase-rust
--probe target/release/examples/project_probe. CI builds the pinned Go binary
from source. See benchmarks/results/project-list-{summary,cases}.json.
48 comparisons include 46 exact bodies and two token diagnostics compared
by code and stage. Fixtures cover a 1000-row cap, tied titles, negative
offset SQLSTATE, changed limits, archived and default projects, labels,
escaped wildcards, cross-workspace exclusion and webhook URL suppression.
The probe only exercises metadata and projection. IAM and browser transport
remain unverified. See m2-project-list-*.log for cargo fmt --all --check,
cargo clippy --locked --all-targets -- -D warnings, cargo test --locked
--workspace (385 passed, three ignored) and cargo build --locked --release
--bins --examples.

### Authorized ListProjects

Re-ran the storage command above with both servers and the release probe.
The 48 probes now also check Connect status, cookies and body. Two token
messages retain runtime-specific suffixes. 36 of 38 additional IAM and
REST responses matched exactly. The two stricter custom-role decisions
are recorded in project-list-access.json and decisions.md. Four Connect-Web
calls agree in JSON and binary modes including issue label color, webhook
projection and continuation. The test uses pinned descriptors and synthetic
HA and SaaS workspaces. This does not test a production IAM deployment.

Ran python3 benchmarks/export_roles.py --source ../bytebase-source --check
and the corresponding auth and metadata descriptor checks. Repeated the
four Cargo gates above (387 passed, three ignored). Evidence is under
benchmarks/results/m2-project-api-*.log and project-list-*.json.

### SearchProjects

The same verify_project_list.py command now exercises both project RPCs.
All 21 additional comparisons matched, including the empty first page,
continuation after filtering, direct and group grants, expired access,
project allUsers on SaaS, archived rows, REST aliases and quoted page
sizes. Eight Connect-Web calls covered both RPCs with both codecs on
both backends. ListProjects kept the documented differences. The four
Cargo gates passed (387 tests passed, three ignored). See project-list-
search.json, project-list-web.json and m2-project-search-*.log.

### GetProject and BatchGetProjects

Ran the same verify_project_list.py command for all four reads. The 26
additional checks include workspace isolation, duplicate IDs, archived
projects, empty batches, REST repeated names, mixed grants, and error
details. The mixed-grant case compares resource sets as documented in
decisions.md. Sixteen Connect-Web calls cover four methods using JSON and
binary on both backends. The four Cargo gates passed. Evidence is in
project-list-get.json, project-list-summary.json and m2-project-get-*.log.

### CreateProject

Ran python3 benchmarks/verify_project_create.py --source ../bytebase-source
--go-binary /tmp/tmp.RAcosBCc1M/go --binary target/release/bytebase-rust.
All 19 cases (24 requests per server) and four Connect-Web calls passed.
For each case the harness compares response, project settings, initial
projectOwner policy and parsed audit data. A forced policy insert failure
rolled back the project. Six concurrent requests produced one creation and
five conflicts per server. Go and Rust selected the first classification
and excluded the supplied webhook endpoint from the audit payload.
See project-create-{cases,summary}.json for fixture results.

Repeated the four Cargo gates (387 passed, three ignored), the project
read suite and verify_login.py against the release binary. See
m2-project-create-*.log. The project read differences described above
remain. CI run 48950137716 passed for the earlier storage commit 14ef97e.

### UndeleteProject

Re-ran verify_project_create.py with restoration on the same isolated
servers. The 11 restoration cases make 16 requests per server and compare
responses, resulting project and policy records, and normalized audit
entries. They cover service-account grants, no access, missing projects,
cross-workspace exclusion, idempotence, a forced update error, REST path
precedence, and six concurrent calls. See project-create-restore.json.
The two descriptor exports passed --check. Cargo fmt, Clippy and workspace
tests passed (387 passed, three ignored).
The release build and rerun of both project suites passed, including
16 Connect-Web read calls and eight creation and restoration calls across
Go and Rust. The previously documented role and token differences remain.
See benchmarks/results/m2-project-restore-*.log and project-create-summary.json.

### SharePoint URL normalization

Ran python3 benchmarks/verify_sharepoint_url.py --source ../bytebase-source
against the pinned Go sharepoint.NormalizeURL package. All 60 results matched
including 27 source test inputs. All 29 accepted URLs remained unchanged on
a second Rust pass. No tenant access, Graph authorization or uploads were
attempted. Raw output is in benchmarks/results/sharepoint-url.json.
The four Cargo gates passed, including 387 tests with three ignored and
the release build of all binaries and examples. See m2-sharepoint-url-*.log.

### Microsoft Graph folder lookup

Ran python3 benchmarks/verify_sharepoint_graph.py --source ../bytebase-source.
27 scenarios exercised 34 lookups and 49 Graph GETs on each implementation.
The script compares exact request paths, headers, response classification,
cache reuse, eviction and recorded retry delays, including the two-minute
cap and five-attempt exhaustion. It checks the Rust-only local token form
and sanitized Entra rejection separately. Three parser diagnostics are
compared by stage. See benchmarks/results/sharepoint-graph.json. No request
uses a live tenant.
The four Cargo gates passed with 388 tests passed and four ignored in the
workspace run. The ignored loopback resolver test ran separately through
the Python harness. Logs are in benchmarks/results/m2-sharepoint-graph-*.log.

### UpdateProject

Ran python3 benchmarks/verify_project_update.py --source ../bytebase-source
--go-binary /tmp/tmp.RAcosBCc1M/go --binary target/release/bytebase-rust.
All 32 comparisons and four Connect-Web calls matched. Responses, project
rows, policies and normalized audit entries were checked after each case.
The fixture covers the secondary create permission, missing targets, mask
inference, default resets, issue colors, workspace classifications, export
entitlement denial, endpoint redaction and an injected update error. It
excludes audit timing and request metadata as in the creation suite.
See benchmarks/results/project-update-cases.json.

Formatting, locked Clippy with warnings denied, workspace tests (388 passed,
4 ignored) and the locked release build of bins and examples passed.
The release rerun also passed 133 project read comparisons (including the
two reviewed role isolation differences), 19 creation and 11 restore cases,
24 read/create/restore browser calls and the 27 local Graph cases.

### DeleteProject and BatchDeleteProjects

Two disposable metadata databases matched across 20 cases and eight
Connect-Web calls using JSON and binary. Comparisons include response,
audit and database state. A trigger suppressed one final project deletion
after descendant cleanup, and both servers rolled the entire batch back.
The successful purge retained the sheet blob, its unrelated reference,
one user query and its star, and the shared database with its schema.
Two Rust-only checks confirmed rejection of managed sample purges with
unchanged project data. See benchmarks/results/project-delete-cases.json.

Formatting, locked Clippy with warnings denied, 388 workspace tests
(4 ignored) and the locked release build passed. The same build also
passed 32 update, 19 create and 11 restore cases with 12 browser calls.

### GetIamPolicy

The two isolated servers matched in 12 cases and four Connect-Web calls.
The suite fixes policy timestamps to compare millisecond etags exactly.
It compares empty and missing policies, archived projects, missing and
cross-workspace resources, permission failures, member conversion and
parsed CEL trees for seven conditions. It checks project, policy and audit
snapshots for changes. See benchmarks/results/project-iam-cases.json.

Formatting, locked Clippy with warnings denied, 388 workspace tests
(4 ignored) and the locked release build passed. The same build passed
the 20 deletion and 32 update cases with 12 additional browser calls.

### SetIamPolicy

The fixture checks each successful etag against its own PostgreSQL row
before replacing the clock value for comparison. Audit deltas are sorted
because Go iterates a map for removals. Tests cover request and policy
etags, invalid roles, deduplication, principal conversion, archived and
foreign projects, conditional grants, tightened expiration rules, a failed
insert and competing writers. A missing v1.AuditData descriptor initially
caused Rust to omit successful audits. The suite compares persisted audit
records including serviceData. See benchmarks/results/project-policy-cases.json.

The release rerun passed 27 policy replacement cases and eight browser
calls. Two requests using the same old etag produced one success and one
409 on each server. Read, delete, update, creation and restore regressions
passed 94 cases and 24 browser calls. Both descriptor regeneration checks,
formatting, locked Clippy with warnings denied, 388 workspace tests
(4 ignored) and the locked release build passed.

### Project webhook mutations

The release build passed 48 Go/Rust comparisons and 12 Connect-Web calls.
The fixture compared stored payloads, responses and normalized audits for
eight providers. It verified UUIDs before replacing generated identifiers,
checked that synthetic webhook credentials did not enter responses or
audits, and exercised insert and update failures. See
benchmarks/results/project-webhook-cases.json.

Formatting, locked Clippy with warnings denied, 388 workspace tests
(4 ignored) and the release build passed. The same binary passed 32 update,
19 create, 11 restore and 27 IAM replacement cases with 20 browser calls.

### TestWebhook

The pinned Go server and Rust test router agreed on 39 comparisons and
four Connect-Web calls. Each sent 30 POSTs to a loopback receiver. Checks
include eight providers, two Teams formats, permission and parent errors,
escaped titles, stored URL redaction and HTTP and provider-level failures.
The receiver compares content type and JSON payload. No external delivery
or latency claim is made. See benchmarks/results/project-delivery-cases.json.

The unmodified release servers matched two additional missing-webhook
checks via Connect and REST, bringing the mutation suite to 50 cases.
The release rerun passed 133 project reads including two reviewed role
scope differences, 12 IAM reads, 27 replacements and 40 browser calls
across these suites. Formatting, descriptor regeneration, locked Clippy,
388 workspace tests (5 ignored) and the locked release build passed.
The delivery suite explicitly invoked the ignored loopback server test.

### Workspace reads and updates

The self-hosted and SaaS fixtures matched 68 comparisons and 32 Connect-Web
calls. Both checked anonymous and invalid-token branding, active and deleted
workspaces, conditional membership, allUsers, explicit mismatch, workspace
IAM etags, title patches, free-plan logo denial, audit payloads and database
errors. Every update compared all workspace payloads. A request naming
another workspace changed only the authenticated workspace. See
benchmarks/results/workspace-read-cases.json.

Two additional Rust-only checks verified that a role bound to a project
cannot grant access to the workspace policy. Formatting, locked Clippy
with warnings denied, descriptor regeneration, 388 workspace tests
(5 ignored) and the release build passed. Regression suites passed 55 login
workspace selections, 47 workspace membership comparisons, 100 workspace
switch cases, 12 project IAM reads and 50 webhook cases with 80 additional
browser calls. CI run 48956367286 passed on cd50605.

### Workspace directory sync token rotation

The paired PostgreSQL fixture passed 20 cases and four Connect-Web calls
(JSON and binary across both servers). Eleven cases ran against the ordinary
release servers. The test-key servers exercised paid logo writes, permission
denials, exact name checks, REST path precedence, token replacement,
contention, trigger rollback and missing settings. Both rotations waited
on an uncommitted edit. Both returned distinct UUIDv4 values, one digest
survived, the edit survived and the other workspace stayed unchanged.
Successful rotation audits contained an empty response object.
See benchmarks/results/workspace-rotate-cases.json.

The shared loopback harness also passed the webhook regression suite
(39 cases, four browser calls and 30 deliveries per server). Formatting,
locked Clippy with warnings denied, 388 tests (five ignored) and the release
build are recorded in benchmarks/results/m2-workspace-rotate-*.log.

### Workspace IAM policy replacement

The release comparison passed 64 cases across SaaS and self-hosted servers
and 16 Connect-Web calls. On both pairs, exactly one writer with the same
etag succeeded. A second test held the advisory lock, reduced the seat
count and released an unversioned writer. Both servers rejected the new
increase with HTTP 429. Tests also covered missing or inactive admins,
groups, mixed-case deduplication, pending invitations, service accounts,
deleted users, rollback and normalized audit deltas. Each loopback SMTP
server received the same three messages, including the encoded login
link. See benchmarks/results/workspace-iam-cases.json.

The project replacement regression passed 27 cases and eight Connect-Web
calls. Formatting, locked Clippy with warnings denied, 388 tests with five
ignored and the release build passed. See benchmarks/results/m2-workspace-iam-*.log.

### Leaving a workspace

Both deployment modes passed 34 Go/Rust comparisons and eight Connect-Web
JSON and binary calls. Checks cover last admin protection, group admins,
leaving a different workspace, native and web switching, unknown or
mismatched refresh tokens, logout, REST path precedence and injected group
or policy failures. The verifier checks the database state and normalized
audit after each call. See benchmarks/results/workspace-leave-cases.json.

The shared session regression passed 100 SwitchWorkspace cases with 64
browser calls. IAM replacement passed 64 comparisons with 16 browser
calls and three loopback invitations per server. Descriptor regeneration,
formatting, locked Clippy with warnings denied, 388 tests (five ignored)
and the release build passed. See benchmarks/results/m2-workspace-leave-*.log.
CI run 48958321678 passed for 80370ac.

### SaaS workspace deletion

The release suite passed 22 paired cases and four Connect-Web calls,
including self-hosted refusal, cross-workspace warning audits, injected
update failure, retained IAM and group data, switching and session clearing.
Four additional paired scenarios compared 15 Stripe requests per server
using a loopback SDK backend and the Rust unit-test router. A failed
cancellation and a credit of 99 cents produced no refund. A 350-cent
credit split into 150 and 200 cents. After an explicit rejection of the
first 150 cents, both servers attempted 350 cents on the next charge.
A Rust-only check stopped after an ambiguous first refund. No external
payment service was contacted. See benchmarks/results/workspace-delete-cases.json.

Both descriptor checks, formatting, locked Clippy with warnings denied,
388 tests (five ignored) and the release build passed. See
benchmarks/results/m2-workspace-delete-*.log.

### RoleService

The role suite passed 90 comparisons and 16 Connect-Web calls. The ordinary
servers covered 34 reads, denials, validation and deletion scenarios. The
ephemeral test-key servers covered 56 comparisons including allowMissing,
same-ID contention, rollback, grant and revoke visibility and all built-in
role payloads. Each comparison checked stored roles across both workspaces
and normalized audit records. See benchmarks/results/role-cases.json.

The regressions passed 19 project creation cases, 11 restoration cases
and 68 workspace comparisons. The permission and descriptor exports,
formatting, locked Clippy with warnings denied, 388 tests (five ignored)
and the release build passed. See benchmarks/results/m2-role-*.log.

### Current, single and batch user reads

The release servers passed 72 paired cases and 24 Connect-Web calls across
SaaS and self-hosted deployments. The fixtures check ordered duplicate names,
first missing name, group visibility, inactive users and the distinction
between active and pending MFA. The public responses excluded the credential
fixtures and last-workspace hint. See benchmarks/results/user-read-cases.json.

The shared Login projection passed 79 Connect and 31 REST Login cases,
100 SwitchWorkspace cases and 88 additional browser calls. Formatting,
locked Clippy with warnings denied, 388 tests (five ignored), descriptor
regeneration and the release build passed. See benchmarks/results/m2-user-read-*.log.
GitHub Actions run 48961660653 passed on c1472db.

### ListUsers

Paired release tests against 746a8d401e9ecce10deec8e0069efe67660cef11
passed 94 comparisons and 24 Connect-Web calls across both deployment modes.
Cases include ties on creation time, snake-case REST query parameters,
resuming with a different size, escaped LIKE literals, invalid token
byte offsets, project grants, a missing project and denied access.
Read calls left audit logs empty. See benchmarks/results/user-list-cases.json.
Locked workspace tests passed 389 with five ignored. Formatting, Clippy,
descriptor regeneration and release builds passed. See
benchmarks/results/m2-user-list-*.log. The three earlier reads passed
72 comparisons and 24 Connect-Web calls again.
The project regression passed 48 list, 38 access, 21 search and 26 get
cases plus 16 Connect-Web calls with the two previously reviewed role differences.

### User deletion and restoration

Release comparisons against 746a8d401e9ecce10deec8e0069efe67660cef11
passed 42 cases and eight Connect-Web calls. They compare persisted
deletion flags, responses and normalized audit payloads across SaaS
and self-hosted modes. Forced database errors left both transitions
unapplied. Direct, group and allUsers admins, the last admin, membership
at the seat limit, denied callers and empty names were exercised.
See benchmarks/results/user-lifecycle-cases.json and the
benchmarks/results/m2-user-lifecycle-*.log files. Formatting, Clippy,
descriptor regeneration, 389 tests with five ignored and release builds
passed. During development the user read, user list, LeaveWorkspace and
workspace IAM suites also passed 72, 94, 34 and 64 cases respectively.

### CreateUser

The paired release suite passed 32 cases and four Connect-Web calls.
It checked permission and SaaS failures, protobuf size limits, duplicate
and deleted accounts, phone validation, password policy, generated and
supplied passwords, seat limits, audit redaction and unchanged IAM
and session state. New bcrypt hashes had distinct salts and cost 10.
See benchmarks/results/user-create-cases.json. The lifecycle and signup
regressions passed 42 and 39 cases plus eight and 24 Connect-Web calls.
Formatting, Clippy, 389 workspace tests with five ignored, release builds
and descriptor regeneration passed. See benchmarks/results/m2-user-create-*.log.

### UpdateUser

Against pinned Go 746a8d401e9ecce10deec8e0069efe67660cef11, 44 release
comparisons and eight Connect-Web calls passed. A trigger rejecting
password_hash updates exposed an extra assignment on title changes.
The corrected implementation passed with that trigger enabled. The suite
also checked password reuse, reset timestamps, target-only session
revocation, missing accounts, field masks and normalized audits.
See benchmarks/results/user-update-cases.json and m2-user-update-*.log
under benchmarks/results. Formatting, Clippy, 389 tests with five ignored,
release builds and descriptor regeneration passed. Login passed 79 Connect
and 31 REST cases plus 24 Connect-Web calls. CreateUser passed 32 cases
and four calls. The lifecycle regression timed out during a REST request
and passed all 42 cases and eight calls on a fresh isolated run.

### UpdateEmail

The release suite against 746a8d401e9ecce10deec8e0069efe67660cef11 passed
19 paired cases and eight Connect-Web calls. A trigger on the final audit
rewrite forced rollback of earlier principal and reference updates. Cases
compare IAM and masking exemptions, saved queries and stars, history,
plans, issues, comments, tasks, runs, grants, releases, revisions, groups
and audit actors. A REST rename restored the address after testing literal
percent and underscore characters. See benchmarks/results/user-email-cases.json.
Formatting, Clippy, descriptor regeneration, 389 tests with five ignored
and the retried release build passed. See benchmarks/results/m2-user-email-*.log.

### RequestReauthCode

Release tests passed 18 paired cases and four Connect-Web calls using
local SMTP and disposable PostgreSQL. Four concurrent requests delivered
one message per server. The suite verified the digest, ten-minute lifetime,
cooldown, eligibility, failure cleanup and audit contents. Rust omits the
server's SMTP 554 text. See benchmarks/results/reauth-{cases,summary}.json.
The earlier mail and email-change regressions passed 66 and 19 cases.
Formatting, Clippy, descriptor regeneration, release builds and 389 tests
with five ignored passed. See benchmarks/results/m2-reauth-*.log.

### ChangePassword

Release testing passed 41 paired cases and four Connect-Web calls.
The proof tests covered required and size violations, password lockout,
MFA and recovery proofs, same-password refusal after proof consumption,
two simultaneous uses of one recovery code, session ownership, audit
redaction and SaaS password restrictions. See benchmarks/results/user-password-cases.json.
Reauthentication, user update and reset regressions passed 18, 44 and
48 cases. Formatting, Clippy, descriptor regeneration, release builds
and 389 tests with five ignored passed. See benchmarks/results/m2-user-password-*.log.

### UserService factor management

The pinned Go server and release Rust binary passed 104 comparisons and
16 Connect-Web calls across self-hosted and SaaS fixtures with isolated
PostgreSQL databases. See benchmarks/results/user-factor-cases.json for
pending secret replacement, proof failures, stale confirmation, concurrent
writes and mandatory MFA. REST initially rejected timestamp strings. Both
pendingVersion spellings now preserve microseconds in the decoder test.
The m2-user-factor logs record descriptor verification, formatting, Clippy,
390 passing tests, five ignored tests and the release build.

### Service accounts

Run python3 benchmarks/verify_service_account.py --source ../bytebase-source
--binary target/release/bytebase-rust with the pinned Go checkout and
disposable PostgreSQL. The release comparison passed 82 cases and 48
Connect-Web calls in JSON and binary across SaaS and self-hosted modes.
The cases check IAM failures, filtered pages, audit redaction, successful
login with each generated key, rejection of the replaced key, duplicate
names through soft deletion and restoration. Results are in
benchmarks/results/service-account-cases.json. The m2-service-account
logs record the descriptor check, cargo fmt --all --check, cargo clippy
--locked --all-targets -- -D warnings, cargo test --locked --workspace
(390 passed, five ignored) and cargo build --locked --release --bins --examples.

### Workload identities

The release comparison in benchmarks/verify_workload_identity.py passed
116 cases and 48 Connect-Web calls. See benchmarks/results/workload-identity-cases.json.
Coverage includes trimmed fields, invalid bindings, archived and wildcard
projects, role checks, updates and recovery of soft-deleted identities.
Repeated verify_service_account.py (82 cases and 48 client calls) and
verify_exchange.py (54 cases) passed on this build. The m2-workload logs
record descriptor, formatting, Clippy, workspace tests (390 passed and
five ignored) and release binaries and examples. No live issuer was used.

### Group reads

The release run of benchmarks/verify_group_read.py passed 72 comparisons
and 24 Connect-Web calls on self-hosted and SaaS fixtures. It covered
SCIM IDs, workspace membership, batch error equivalence, duplicates,
project grants, allUsers, escaping and pagination. Both servers treated
negative page sizes as the default. See benchmarks/results/group-read-cases.json
and the m2-group-read logs for descriptor, formatting, Clippy, tests
(390 passed and five ignored) and release build evidence.
The same release also passed 94 user list, 82 service account and 116
workload identity comparisons after the account filter change.

### Group mutations

Run benchmarks/verify_group_write.py with the pinned source and release
server. The free plan uses the release binary. Licensed operations use
the loopback Rust test server and a Go build with a temporary test public
key. The 33 comparisons and 12 Connect-Web calls include owner access,
workspace member creation permission, domain restrictions, external
groups and a failing saved_query trigger. The failed rename left both
tables unchanged. See benchmarks/results/group-write-cases.json and
the m2-group-write logs for descriptor, formatting, lint, tests (390
passed, five ignored) and release gates. Release regressions passed 72
group reads, 32 user creates and 79 Login cases. The existing REST
audit user-agent difference remains.

### Identity provider reads

The pinned Go and release Rust servers passed 44 comparisons and 16
Connect-Web calls across SaaS and self-hosted modes, with isolated
PostgreSQL and loopback discovery. See benchmarks/results/provider-read-cases.json
and the m2-provider-read logs for descriptor, formatting, Clippy, workspace
tests (390 passed, five ignored) and release build evidence. Rerunning
verify_auth_info.py matched 54 of 60 cases with the existing wrong-type,
duplicate, unfinished, empty, truncated and abrupt-close differences.

### Identity provider writes

The free release server and the licensed loopback test server passed
42 comparisons and 12 Connect-Web calls against Go. The fixture uses
temporary test keys. A validation-only success initially wrote an audit
row in Rust. The corrected suite verifies both successful and rejected
validation, retained secret fields, duplicate IDs, authorization and
workspace scope. See benchmarks/results/provider-write-cases.json and
the m2-provider-write logs for the descriptor check, formatting, Clippy,
390 passing tests, five ignored tests and release binaries and examples.
The same release passed 44 provider read and 50 project webhook cases.

### Identity provider connection tests

See benchmarks/results/provider-test-cases.json for 15 Go and release
Rust comparisons, four Connect-Web calls and a Rust-only guard requiring
fresh credentials after a connection change. The loopback fixture checks
claim mapping and absence of account and session creation. Login regression
suites passed 22 OAuth2, 33 OIDC and 28 LDAP cases. The m2-provider-test
logs cover descriptor parity, formatting, strict Clippy, 390 passing tests,
five ignored tests and the release build including examples.

### SheetService

The release comparison in benchmarks/results/sheet-cases.json passed 32
cases plus 12 JSON and binary Connect-Web calls. Coverage includes Unicode
preview versus byte size, duplicate batch order, six concurrent writes
across two projects, rollback on reference failure, IAM and audit omission.
Initial runs exposed an extra empty array and missing audit parents in Rust.
The m2-sheet logs record the descriptor check, formatting, strict Clippy,
390 passing Rust tests, five ignored tests and release binaries and examples.

Project deletion regression exposed variable order in the Go permission
denial. The source iterates projectIDMap in acl.go. The fixture verifies
the original order in both the message and protobuf detail before sorting
the two resources for comparison. Provider testing passed 15 paired cases,
one Rust-only guard and four client calls on this release.
Two reruns of project deletion passed 20 cases and eight client calls each.

### QueryHistoryService

See benchmarks/results/history-cases.json for 49 paired cases, 12
Connect-Web calls and a Rust-only workspace check. Cases cover the SQL
editor's combined search filter, normalized whitespace, wildcard IAM,
creator privacy, optional errors and durations, archived projects, missing
principals and pagination ties. The m2-history logs record descriptor
verification, formatting, strict Clippy, 390 passing tests, five ignored
tests and release builds. Sheet and project deletion regressions passed
32 and 20 paired cases respectively. Full CEL diagnostics and browser
interaction remain unverified.

### Audit search

The free release server and isolated licensed test server passed 61
comparisons plus eight JSON and binary Connect-Web calls. Temporary keys
exercise TEAM retention and ENTERPRISE history. The fixture checks
self-auditing, typed policy deltas, provenance fields and both directions
of Go/Rust token continuation. Each traversal produces one audit entry
per page and terminates in both sort orders. See benchmarks/results/audit-search-cases.json
and m2-audit-search logs for descriptor parity, formatting, strict Clippy,
390 passing tests, five ignored tests and the release build. History and
sheet regressions passed 49 and 32 paired cases.

### Audit export

See benchmarks/results/audit-export-cases.json for 45 cases on free,
TEAM and ENTERPRISE fixtures plus 24 client calls. The free cases use
the release binary and paid scenarios use the loopback test server.
Compared text outputs after the documented status spacing normalization,
decoded worksheet cells, empty exports, expired rows, page continuations
and absence of export bytes in self-audits. The m2-audit-export logs
record descriptor parity, formatting, strict Clippy, 390 passing tests,
five ignored tests and the release build. Audit search again passed
61 cases and eight client calls.
Directory sync rotation passed 20 regression cases and four client calls.

### Saved query reads, policy and stars

The release fixture in benchmarks/results/saved-read-cases.json passed 40
paired cases and 12 Connect-Web calls. A foreign project initially returned
the saved query diagnostic. Resolving the project first restored the Go
error. Cases include canonical and stale group references, project grants
with time and resource conditions, private stars, full reads and preview
sizes. The m2-saved-read logs cover descriptor verification, formatting,
strict Clippy, 391 passing tests, five ignored tests and release builds.
Regression suites passed 12 project IAM, 27 policy and 49 history cases.

### Saved query policy writes

The release comparison in benchmarks/results/saved-policy-cases.json
passed 22 cases and 12 Connect-Web calls. Competing writes using the
same etag yielded one success and one aborted response. Injected failure
preserved the stored grants. The suite also checks validation details,
duplicate members and levels, and warning severity for hidden denials.
The m2-saved-policy logs cover descriptor verification, formatting, strict
Clippy, 391 passing tests, five ignored tests and release builds. Rechecked
40 saved query reads, 27 project policy cases and 12 project IAM cases.

### Saved query folders and deletion

benchmarks/results/saved-organize-cases.json records 25 passing release
comparisons and eight Connect-Web calls. Injected failures preserved
folders, query rows and stars. Cases include literal wildcard characters,
nested paths, editor denial, repeated deletion and audit severity.
The m2-saved-organize logs cover descriptor verification, formatting,
strict Clippy, 391 passing tests, five ignored tests and release builds.
Rechecked 40 read, 22 policy and 20 project deletion cases.

### Saved query governance reads

benchmarks/results/saved-list-cases.json records 31 passing release
comparisons and eight Connect-Web calls. A principal with only list
permission received all 2,097,153 bytes. Other cases cover workspace
scope, conditional permissions, sort ties, filter errors and tokens
reused across Connect and REST. The m2-saved-list logs cover descriptor
verification, formatting, strict Clippy, 391 passing tests, five ignored
tests and release builds. Rechecked 40 read, 22 policy and 25 folder
and deletion cases. Unusual malformed CEL diagnostics remain unverified.

### Saved query discovery

benchmarks/results/saved-search-cases.json records 65 passing release
comparisons and eight Connect-Web calls. Coverage includes caller and
group visibility, explicit sharing versus broad read grants, folder
ancestors, filters, stable pages and the 2 MiB ASCII preview boundary.
The m2-saved-search logs cover descriptor verification, formatting,
strict Clippy, 391 passing tests, five ignored tests and release builds.
Rechecked 40 read, 31 list, 22 policy and 25 folder and deletion cases.

### Saved query writes

benchmarks/results/saved-write-cases.json records 48 passing release
comparisons and eight Connect-Web calls. The fixture checks UTF-8 errors,
canonical and dangling database references, masks, hidden denials, audit
redaction, forced insert and update failures, and full reload beyond the
preview boundary. It checks generated names and timestamps for presence,
then compares normalized responses and audits. The m2-saved-write logs
cover descriptor verification, formatting, strict Clippy, 391 passing tests,
five ignored tests and release builds. The five other saved query suites
passed 183 comparisons and 48 Connect-Web calls.

### CEL batch conversion

benchmarks/results/cel-service-cases.json records 103 passing release
comparisons and eight Connect-Web calls. The fixtures compare expression
IDs, grouped logical expressions, literals, six collection macro forms,
batch ordering and selected errors. The m2-cel-service logs cover descriptor
verification, formatting, strict Clippy, 391 passing tests, five ignored
tests and release builds. Rechecked 2,488 IAM condition comparisons,
32 limit cases, 12 project IAM, 27 project policy, 64 workspace IAM and
42 logout cases. The fork patch matches its pinned upstream hashes.
Malformed CEL diagnostics outside the fixtures and optional syntax
remain unverified. Comprehension deparsing errors omit Go addresses.

### SQL review configuration reads

benchmarks/results/review-read-cases.json records 14 passing release
comparisons and eight Connect-Web calls. The cases cover anonymous
access, member reads, disabled configurations, typed payloads, tag
references, malformed names and workspace boundaries. The m2-review-read
logs cover descriptor verification, formatting, strict Clippy, 391 passing
tests, five ignored tests and release builds. Rechecked 103 CEL and
90 role comparisons with synthetic test fixtures.

### SQL review configuration writes

benchmarks/results/review-write-cases.json records 42 passing release
comparisons and twelve Connect-Web calls. The fixtures compare API
responses, persisted rules, enforced and disabled tags, foreign workspace
isolation and audit entries. They exercise validation, duplicate IDs,
allow_missing permissions, inferred masks and repeated deletion.
The m2-review-write logs cover descriptor verification, formatting,
strict Clippy, 391 passing tests, five ignored tests and release builds.
Rechecked 14 review read and 27 project policy comparisons.

### Organization policy reads

benchmarks/results/org-read-cases.json records 52 passing release
comparisons and eight Connect-Web calls. Coverage includes defaults,
disabled policies, workspace boundaries, masking permissions, wildcard
parents and malformed filters. The fixture compares policy state before
and after reads using all four key columns. The m2-org-read logs cover
descriptor verification, formatting, strict Clippy, 391 passing tests,
five ignored tests and release builds. Rechecked 14 review reads, 42
review writes, 12 project IAM and 27 project policy cases.

### M2 DeletePolicy and permission denial audit projection

Against 746a8d401e9ecce10deec8e0069efe67660cef11 on separate disposable
PostgreSQL databases, verify_org_delete.py compared 20 responses, audit
records and policy snapshots. Four Connect-Web calls used JSON and binary.
The cases include archived projects, disabled rows, missing defaults,
project grants, masking permissions, malformed names and foreign scopes.
See benchmarks/results/org-delete-cases.json. The audit search suite passed
63 comparisons and eight web calls using a debug binary for free and a
test server with fixture keys for the two paid plans. Both plans exercised
a Go permission detail in a stored status. See audit-search-cases.json.

The m2-org-delete logs cover descriptor reproduction, formatting, strict
Clippy, 391 passing tests, five ignored tests and the release build.
Release regressions for org_read, project_iam, project_policy and saved_policy passed 113 comparisons and 32 web calls.

### M2 CreatePolicy and UpdatePolicy

Against 746a8d401e9ecce10deec8e0069efe67660cef11, verify_org_write.py
passed 60 isolated comparisons. These comprise 34 free cases on the
release binary, five TEAM and 21 ENTERPRISE cases on test servers using
local fixture keys. Eight Connect-Web calls exercised both encodings.
See benchmarks/results/org-write-cases.json. Checks include complete
policy snapshots and audit comparisons for updates, upserts, mask errors,
IAM denials, plan guards, invalid rules, algorithm validation and salt
redaction. All salt values in this evidence are synthetic.

The m2-org-write logs include descriptor verification, formatting, strict
Clippy, 391 passed tests with five ignored and a release build. Regression
runs of org_read, org_delete, project_iam and review_write passed 126
comparisons and 28 Connect-Web calls. The tests do not establish exact
CEL diagnostic parity for arbitrary expressions, malformed oneof error
text, concurrent deletion during update, MCP or browser workflows.

### M2 DatabaseGroupService

Against 746a8d401e9ecce10deec8e0069efe67660cef11, verify_database_groups.py
passed 38 comparisons on disposable PostgreSQL databases and eight
Connect-Web calls. The release binary handled 22 free cases and a test
server with a synthetic TEAM key handled 16. The suite compares responses,
group rows and audit records. It covers project authorization, basic and
full views, inherited and overridden environment, label membership, deleted
database exclusion, archived projects, validateOnly, duplicate IDs, update
masks and allowMissing. See benchmarks/results/database-groups-cases.json.
Arbitrary CEL compiler diagnostics, query timeouts and concurrent
group modifications remain outside the comparisons.

The m2-database-groups logs cover descriptor reproduction, formatting,
strict Clippy, 391 passed tests with five ignored and a release build.
Regressions for org_read, org_delete, project_iam and project_delete passed
104 comparisons, 24 web calls and two Rust sample guards.

### M2 DatabaseCatalogService

On separate disposable PostgreSQL databases against
746a8d401e9ecce10deec8e0069efe67660cef11, verify_database_catalog.py
compared 32 release cases and eight JSON or binary Connect-Web calls.
The suite checks scoped paths, deleted databases and instances, archived
instance owners, project grants, absent schema, columns and object
representations, recursive semantic types, clearing and a forced PostgreSQL
write error followed by a read. It compares complete schema table snapshots
and audit records. See benchmarks/results/database-catalog-cases.json.
The m2-database-catalog logs cover descriptor reproduction, formatting,
strict Clippy, 391 tests passed with five ignored and the release build.
Concurrent ownership transfer and malformed legacy configurations remain
outside this suite.
The database_groups, project_iam and saved_write regression suites passed 98 comparisons and 20 web calls.

### M2 Instance roles and changelogs

Against 746a8d401e9ecce10deec8e0069efe67660cef11 on separate disposable
PostgreSQL databases, the release binary passed 20 instance role cases
and 36 changelog cases. Each suite also passed eight Connect-Web calls.
See benchmarks/results/instance-roles-cases.json and changelog-cases.json.
The tests cover role attribute presence, grant masking with synthetic
markers, shared and project instances, simultaneous timestamps, continuation
tokens, status and time filters, snapshot restrictions, plan title joins
and non-ASCII schema size. They do not exercise live engine grants or
every malformed filter diagnostic.

The m2-database-reads logs cover descriptor reproduction, formatting,
strict Clippy, 391 passed tests with five ignored and a release build.
Regressions passed database_catalog (32 cases), project_iam (12) and
project_list (48 probe cases, plus RPC checks including two documented
role differences). These three suites made 28 Connect-Web calls.

### M2 RevisionService

verify_revisions.py compared 36 Go and Rust cases against separate
PostgreSQL databases, including audit and persisted rows. The fixtures
fix generated IDs, creation times and deletion times in both databases.
The suite exercises paging, historical links, project and instance
scope, sheet checks, late batch failure and deleted rows. Connect-Web
made 16 calls across JSON and binary. Malformed-name diagnostics,
concurrent database changes and browser workflows remain unverified.

The m2-revisions logs cover descriptors, formatting, strict Clippy,
391 passing tests with five ignored and the optimized build.
Regressions passed database_catalog (32), changelog (36), sheet (32)
and project_iam (12), with 32 additional Connect-Web calls.

### M2 ReleaseService

verify_releases.py passed 45 cases on isolated Go and Rust PostgreSQL
fixtures and 28 calls from Connect-Web in JSON and binary. It compares
responses, audits, releases, sheet blobs and project references including
invalid files, sorting, inline content, a missing project reference, VCS
metadata, UTC and Asia/Ho_Chi_Minh date templates, repeated iterations,
soft deletion and ambiguous IDs. Creation times are fixed in the fixtures.
Train names use the actual date and can change at midnight. Concurrent
iterations, arbitrary timezone aliases, malformed CEL diagnostics,
CheckRelease and React end-to-end behavior remain unverified.

The m2-releases logs cover descriptors, formatting, strict Clippy, 391
passing tests with five ignored and the optimized build. Release regressions
passed revisions (36), sheet (32) and project_iam (12) with 32 web calls.

### M2 Access grant queries and state changes

The m2-access-grants logs cover descriptor generation, formatting,
strict Clippy, 391 passing tests with five ignored and the optimized
build. verify_access_grants.py compares PostgreSQL rows and responses,
including caller-only searches, workspace boundaries, literal equality
versus whitespace-normalized substring matching, grant expiry, pending
issue decisions, sorting and pagination. State-change checks also compare
audit records. Both test databases fix update times using triggers.
The paid checks use ephemeral test keys with separate test executables.
No production key, customer license or external provider is involved.

All 67 comparisons passed, including 50 read cases, three FREE action
cases, three TEAM and eleven ENTERPRISE action cases. Connect-Web made
20 calls in JSON and binary on the FREE pair. Regressions passed releases
(45), project_iam (12) and history (49 plus one Rust-only check) with
44 web calls. Concurrent state changes, malformed expression diagnostics,
MCP authorization and browser workflows remain unverified.

### M2 Subscription reads, export and license replacement

verify_subscription.py passed 40 Go/Rust cases across FREE and synthetic
TEAM and ENTERPRISE fixtures. Connect-Web made 12 calls on the FREE pair.
The suite checks permission denials, etags, CSV quoting, formula escaping,
workspace isolation, unknown providers, audit omissions and preservation
of other SYSTEM fields. Paid fixtures use isolated test binaries. Malformed
JWT diagnostics beyond segment counts, SaaS billing and browser workflows
remain open. The m2-subscription logs cover descriptors, formatting,
strict Clippy, 391 tests passed with five ignored and the optimized build.
Release regressions passed access_grants (67) and workspace_rotate (20)
with 24 additional Connect-Web calls.

### M2 Setting reads and SMTP testing

verify_settings.py compares all ten public setting types, missing and
unknown names, workspace member permissions, rejection of SYSTEM and
redaction of synthetic secrets. It checks stored settings before and
after requests and verifies the recipient, subject and body at a local
SMTP receiver, including CRAM-MD5 with a saved synthetic password.
Unverified areas include MCP sessions, malformed metadata diagnostics,
live mail providers and complete browser workflows.

All 37 release cases and 12 Connect-Web calls passed. The m2-settings
logs cover descriptor reproduction, formatting, strict Clippy, 391 tests
passed with five ignored and the optimized build. Release regressions
passed org_read (52), mail (66) and workspace_rotate (20), with 12
additional Connect-Web calls.

### Masked setting writes

The release verifier in benchmarks/verify_setting_write.py passed 47
Go/Rust cases and four Connect-Web calls with disposable PostgreSQL,
synthetic credentials and local plan fixtures. The setting-write-cases.json
evidence includes Enterprise audit history readback. No live provider
or browser integration was exercised. The m2-setting-write logs cover
both descriptor exports, formatting, strict Clippy, 391 tests passed,
five ignored and the release build. Regression suites passed 37 settings
cases and 63 additional cases with 20 web calls across the two suites.

### Environment and classification changes

The release run of benchmarks/verify_environment.py passed 34 paired
cases, four Connect-Web calls and two Rust rollback checks. In two
preview cases the responses agree but the pinned Go service detaches
assignments. Rust leaves them intact. See environment-cases.json for
the explicit differences. A PostgreSQL trigger rejected the final
setting write after assignment cleanup in each Rust plan fixture.
The verifier checked the resulting setting, project, instance and
database state. The m2-environment logs record formatting, strict
Clippy, 391 tests passed with five ignored and the optimized build.
Regression suites passed settings (37), setting_write (47) and database_catalog (32) with 24 web calls in total.

### Workspace profile changes

The profile-write-cases.json run passed 68 comparisons and four
Connect-Web calls. Each plan queued two disjoint masked writes while
a separate SQL transaction held the profile row. Both APIs preserved
all three edits and the synthetic directory token hash. The verifier
checked both audit before-images and rejected secret disclosure. The
m2-profile-write logs cover formatting, strict Clippy, 391 tests passed
with five ignored and a release build. This does not exercise real
external integrations, browser workflows or runtime logging changes.
Regression runs passed audit search (63), export (45), token rotation (20) and environment (34) with 40 web calls and two Rust rollback checks.

### Semantic types and approval rules

The semantic-write and approval-write release suites passed 30 and 17
paired cases respectively, with four Connect-Web calls each. Fixtures
exercise built-in type IDs, unchanged legacy masks, UTF-8 byte bounds,
signed ranges, masked audit fields, approval sources, role order,
fallback CEL scope and issue label references. Free uses release
binaries. Enterprise uses test builds with ephemeral license keys.
Regression suites passed organization writes (60) and settings (37)
with 20 web calls. The m2-governance-settings logs cover formatting,
strict Clippy, 391 tests passed with five ignored and the release build.

### Messaging settings

The im-write suite passed 11 release cases and 26 cases on test
binaries with loopback endpoints, plus four Connect-Web calls.
The receiver checked Slack scopes, WeCom query fields, Feishu and Lark
tenant and contact calls, Teams token and lookup, and the DingTalk
test payload. The mobile request differs as recorded in decisions.md.
No live provider was contacted. The m2-im-write logs cover formatting,
strict Clippy, 391 tests passed, five ignored and the optimized build.
Regression suites passed 47 setting writes and 68 profile writes
with eight web calls.

### AI chat

The release suite compared 44 cases and four Connect-Web calls using
local OpenAI Chat Completions and Responses, Azure OpenAI, Claude and
Gemini fixtures. It checked outbound payloads, tool calls and typed
retry details. See ai-chat-cases.json and the m2-ai-chat logs for
descriptor reproduction, formatting, strict Clippy, 393 tests passed
with five ignored and the optimized build. Regressions passed 37
settings reads, 47 writes and 79 Login cases plus 31 Login REST cases
and 40 web calls. Live model behavior was outside this test.

### Database lookup

The database-read suite passed 43 cases and eight Connect-Web calls.
It compared shared and project instances, REST aliases, deletion,
environment overrides, ordered duplicates, wrong parents, missing rows,
authorization and synthetic Azure, AWS, Google Cloud and Vault fields.
The m2-database-read logs cover both descriptor hashes, formatting,
strict Clippy, 393 passing tests with five ignored and the release build.
Catalog, revision and AI chat regressions passed 32, 36 and 44 cases
respectively with 28 web calls.

### Database listing and search

The database-list suite passed 58 release cases and eight web calls,
covering all four parent forms, isolated workspaces, active project
visibility, stable pages, deleted resources and CEL predicates. The
m2-database-list logs cover descriptor reproduction, formatting,
strict Clippy, 395 passing tests, five ignored and the optimized build.
Lookup, catalog and revision checks passed 43, 32 and 36 cases with
32 web calls. The project regression suite passed 48 list cases,
38 access checks, 21 searches, 26 gets and 16 web calls with its two
previously reviewed role differences.

### Database writes and stored schemas

The release build passed 34 paired update cases with eight web calls
and 15 stored schema cases with four web calls. The database-write
suite compared final database rows and grouped audit entries by parent.
An AFTER UPDATE trigger forced both stores to roll back a transfer,
environment assignment and label change. A Rust-only race held the
row through a concurrent project transfer, confirmed the writer was
blocked in PostgreSQL and verified that the old writer was rejected.
The m2-database-write logs cover descriptor reproduction, formatting,
strict Clippy, 395 passing tests with five ignored and the release build.
List, lookup, catalog and revision regressions passed 58, 43, 32 and
36 cases respectively with 40 web calls.

### Stored metadata and instance reads

Against Go 746a8d4, release verification passed 31 stored metadata cases
and four web calls. Of 67 instance cases, 65 matched and two exercised
reviewed differences. Go returned PostgreSQL 42P18 for host and port
equality. Rust binds text parameters and returns matching instances.
Eight instance web calls passed. Instance roles, database listing, lookup,
writes and stored schema passed 170 regression cases and 36 web calls.
See benchmarks/results/{database-metadata,instance-read}-cases.json and
m2-database-metadata logs for both descriptor checks, formatting, strict
Clippy, 395 passing tests, five ignored tests and the release build.
Fixtures cover stored sample schemas and selected filters only.

### Instance lifecycle

The m2-instance-lifecycle logs cover descriptor reproduction, formatting,
strict Clippy, 395 passing tests with five ignored and the release build.
Against Go 746a8d4, 30 paired cases and eight Connect-Web calls passed
(benchmarks/results/instance-lifecycle-cases.json). Both PostgreSQL
databases rolled back purge under an injected failure. With nine active
instances, the fixture held advisory lock 1009 until both restores were
waiting. Both implementations returned one HTTP 200 and one 429 and
finished with ten active instances.
Instance reads, roles, database writes, stored metadata and subscriptions
passed 192 regression cases and 40 web calls, including the two reviewed
instance filter differences.

### Instance creation and masked updates

The m2-instance-update logs record descriptor reproduction, formatting,
strict Clippy, 395 passing tests, five ignored tests and the release build.
Against Go 746a8d4, verify_instance_create.py passed 29 cases and eight web
calls. With nine active instances and one slot left, direct creation and
allowMissing competed for the same workspace lock. Each implementation
returned one HTTP 200 and one 429. verify_instance_update.py passed 64
cases and eight web calls. A trigger forced rollback on both databases.
A Rust-only ownership race rejected a stale writer. Evidence includes
persisted state comparisons and redacted audit payloads in the test
harness, with replies and audits in instance-{create,update}-cases.json.
Lifecycle, instance reads, database writes, project creation and project
restoration passed 161 regression cases and 32 web calls, including the
two previously reviewed instance filter differences.

### Instance data source methods

Against Go 746a8d4, verify_instance_sources.py compared 50 paired cases
and 12 Connect-Web calls. Free-plan checks used the release binaries.
TEAM and ENTERPRISE used disposable public keys in a Go build overlay and
the Rust loopback test server. Each paid suite covered inactive instances,
edits, removal, re-addition, REST and allowMissing. The harness compared
stored metadata and redacted audit payloads after each call and checked
password clearing. See benchmarks/results/instance-sources-cases.json.
The update, creation, lifecycle, read and database-write regressions
passed 224 cases and 40 web calls, including the two reviewed instance
filter differences. The release build used an isolated copy checked
against the main checkout. A stale generated transport initially failed
compilation. Regenerating from the current descriptor fixed the build.
The m2-instance-sources logs cover descriptor reproduction, formatting,
strict Clippy, 395 passing tests, five ignored tests and the release build.

### PostgreSQL preview and connection checks

verify_pg_preview.py compared Go 746a8d4 and the Rust release using a
separate loopback PostgreSQL server with SCRAM authentication. All 21
paired cases, eight Connect-Web calls and two Rust transport guards
passed. Cases include ordered catalog filtering, project IAM, stored and
inline sources, and validation without writes or successful audit rows.
The m2-pg-preview logs cover descriptor generation, formatting, strict
Clippy, 397 passing tests, five ignored and the release build. Creation,
updates, reads and data source regressions passed 210 cases and 36 web
calls including the two documented instance filter differences.

### PostgreSQL TLS

The Rust release and Go 746a8d4 passed six verify_pg_tls.py cases and
four Connect-Web calls against a loopback PostgreSQL server requiring
TLS and SCRAM. A disposable CA signed the server certificate. Tests
covered trusted and unrelated roots, malformed PEM, inline preview,
storage and reuse. For an untrusted root the harness checked status,
audit failure and redaction, normalizing driver diagnostics. Header
parity requires a separate check. See pg-tls-cases.json and m2-pg-tls
logs for formatting, strict Clippy, 397 passing tests, five ignored
and the release build. The preview, creation, update and data source
suites passed 164 regression cases and 36 web calls.

### PostgreSQL client authentication

The release passed 18 Go/Rust comparisons and eight Connect-Web calls
against loopback PostgreSQL with disposable certificates. The expanded
pg-tls-cases.json covers client authentication, stored credential reuse,
redaction, failure classification and REST versus Connect headers.
Driver diagnostics are normalized. Checks retain the audit result,
status and public error category. The preview, create, update and source
suites passed another 164 cases and 36 web calls, including paid test
fixtures. See m2-pg-mtls logs for formatting, strict Clippy, 397 tests
passed, five ignored and the release build.

### Masked TLS rotation

The expanded pg-tls-cases.json records 30 paired cases and eight web
calls for Go 746a8d4 and Rust release. The 12 added cases exercise
certificate retention, pair rotation, rejected replacements and
clearing stored credentials on disable. Only disposable loopback
targets were used. The preview, creation, update and source suites
passed 164 regression cases and 36 web calls. See m2-pg-tls-patch
for formatting, strict Clippy, 397 tests passed, five ignored and
the release build.

### Issue comment reads

The release passed 38 comparisons with Go 746a8d4 and eight Connect-Web
calls. Cases cover thread filtering, authorless review events, private
fingerprint omission, project permissions, pagination with tied timestamps,
missing resources and read audit counts. Database reads and lists passed
101 regression cases and 16 web calls. See issue-comments-cases.json
and m2-issue-comments logs for descriptor verification, formatting,
strict Clippy, 399 tests passed, five ignored and release compilation.

### Review status

The Rust release and Go 746a8d4 passed 15 paired cases and four web
calls, plus 38 issue comment regressions and eight web calls. Coverage
includes a one-unit difference above the JavaScript safe integer range,
missing plans, state conversion, failure codes and project isolation.
See review-run-cases.json and m2-review-run logs for descriptor checks,
formatting, strict Clippy, 400 tests passed, five ignored and release build.

### Issue comment creation

Go 746a8d4 and Rust release passed 35 comparisons and four web calls
including the comment length limit, project permissions, valid and
invalid SQL anchors, replies to resolved threads, audit content and
persisted values. Generated IDs and times were normalized after checking
their relationships. The read suites passed 53 cases and 12 web calls.
See issue-comment-create-cases.json and m2-issue-comment-create logs
for descriptor verification, formatting, Clippy, 402 tests passed,
five ignored and release compilation.

### Issue comment updates

The release passed 30 paired comparisons with Go 746a8d4 and four web
calls, including state-only updates, protected review text, mixed masks,
allowMissing authorization and warning severity. A separate Rust check
verified that resolution with a linked plan left both fields unchanged.
The create and read suites passed 88 regression cases and 16 web calls.
See issue-comment-update-cases.json and m2-issue-comment-update logs for
descriptor checks, formatting, Clippy, 402 tests passed, five ignored and
release compilation.

### Issue lookup

GetIssue passed 19 paired cases and four web calls against Go 746a8d4.
Coverage includes role and access grants, plan references, draft reads,
approval states, project membership and missing issues. The comment and
review suites passed 118 regressions and 20 web calls. See issue-read-cases.json
and m2-issue-read logs for descriptor checks, formatting, strict Clippy,
403 tests passed, five ignored and release compilation.

### Issue lists and search

The Rust release and Go 746a8d4 matched on 60 paired cases and eight
web calls. Tests cover project scopes, drafts, tied IDs, full-text and
punctuation queries, next approvers, filters, pagination and invalid
requests. The comparison caught mixed-case query ranking and four filter
diagnostics. All five matched on rerun. Other issue suites passed 137
regression cases and 24 web calls. See issue-list-cases.json and
m2-issue-list logs for descriptor checks, formatting, strict Clippy,
404 tests passed, five ignored and release compilation.

### Issue metadata updates

Release Go/Rust comparison passed 25 cases and four web calls. Changed
update timestamps were normalized. A separate concurrent draft change
aborted both writes without a title or activity change. Regression suites
passed 197 cases and 32 web calls. See issue-edit-cases.json and
m2-issue-edit logs for descriptors, formatting, strict Clippy, 405 tests
passed, five ignored and the release build.

### Draft issue creation

Release comparison passed 18 cases and four web calls, normalizing
creation timestamps after checking they matched update timestamps.
Three concurrent pairs matched across servers. Same-creator retries
returned one draft, competing creators got 200 and 409, and different
plans received distinct consecutive IDs. A separate targeted change
started a Go review while Rust declined before insertion. Issue and
review regressions passed 222 cases and 36 web calls. See
issue-draft-cases.json and m2-issue-draft logs for descriptors, formatting,
strict Clippy, 406 tests passed, five ignored and release compilation.

### Plan lookup

GetPlan passed 15 paired cases and four Connect-Web calls against the
release binary. Fixed timestamps allowed direct response comparison.
Cases cover linked drafts, approval status, release and sheet specs,
check counts, skipped tasks, retries and removed environments. The issue
and review regression suites passed 240 cases and 40 web calls.
See plan-read-cases.json and m2-plan-read logs for descriptor checks,
formatting, strict Clippy, 406 tests passed, five ignored and release build.

### Plan listing

Release Go and Rust servers returned the same results for 47 ListPlans
cases (28 successes, 16 invalid arguments, one each unauthenticated,
denied and missing) plus four JSON and binary Connect-Web calls.
The three consecutive pages contained IDs [9,6,5], [4,3,2] and [1].
The exact project predicate yielded an empty list for projects/-.
Debug comparison caught a PostgreSQL limit type mismatch, negative page
size handling and two CEL diagnostics. The release rerun passed after
correction. Nine regression suites passed 255 cases and 44 web calls.

See benchmarks/results/plan-list-cases.json and m2-plan-list-*.log.
Descriptor export with --check, cargo fmt --all --check, cargo clippy
--locked --all-targets -- -D warnings and cargo test --locked --workspace
(407 passed, five ignored) completed before the interruption. The resumed
orca-build cargo build --locked --release --bins --examples succeeded.
The comparison used orca-build python3 benchmarks/verify_plan_list.py
with --source ../bytebase-source --binary target/release/bytebase-rust
and --go-binary pointing to the pinned Go server. The source tree,
descriptors and fixture files matched the tested staging copy.

### Plan check reports

GetPlanCheckRun passed 17 release comparisons and four Connect-Web calls.
Two projects shared the same plan and check IDs. The active project
returned RUNNING and the archived project returned the default status
for AVAILABLE. Using an archived project prevents the Go scheduler from
claiming the queued fixture. The client checked report positions and
the exact int64 affected row count 9007199254740993. Responses omitted
approvalInputVersion. Reads left audit logs empty. Ten regression suites
passed 302 cases and 48 web calls.

See benchmarks/results/plan-check-read-cases.json and the
m2-plan-check-read logs. Descriptor export with --check, cargo fmt --all
--check, cargo clippy --locked --all-targets -- -D warnings and cargo test
--locked --workspace (407 passed and five ignored) succeeded. The resumed
orca-build cargo build --locked --release --bins --examples succeeded.
Ran orca-build python3 benchmarks/verify_plan_check_read.py with the
pinned --source, --go-binary and release --binary. The staged Rust source,
descriptor and fixture files matched the destination.

### Plan check cancellation

CancelPlanCheckRun passed 14 release comparisons and four web calls.
LISTEN observed one bytebase_signal per successful cancellation and
none for rejected operations. A blocked update lost its version race,
returned failed_precondition, preserved RUNNING at version 8 and sent no
notification. The zero-version notification omitted approvalInputVersion.
The fixture compares audit payloads except latency and request metadata,
and compares whether the update clock changed. Eleven regression suites
passed 319 cases and 52 web calls. This does not exercise in-process worker
interruption or consumption of notifications by another Rust server.

See benchmarks/results/plan-check-cancel-cases.json and
m2-plan-check-cancel-*.log. Sequential orca-build invocations passed
descriptor export with --check, cargo fmt --all --check, cargo clippy
--locked --all-targets -- -D warnings, cargo test --locked --workspace
(407 passed and five ignored), cargo build --locked --release --bins
--examples and python3 benchmarks/verify_plan_check_cancel.py with the
pinned --source, --go-binary and release --binary.

### CreatePlan and UpdatePlan

Against pinned Go 746a8d401e9ecce10deec8e0069efe67660cef11 and separate
PostgreSQL databases, the Rust release passed 39 create, 26 metadata
edit and 9 spec cases plus 12 Connect-Web calls. Both servers allocated
IDs 110 and 111 under contention. The fixtures compare durable plan,
draft, history and audit effects, allowing for request clocks and
latency. They exercise rollback on a linked draft write failure and a
rollout appearing during a spec update. Twelve related plan, issue,
comment and review suites passed 333 cases and 56 web calls.

A separate SQL-target probe confirms an outstanding difference. Go
inserts the plan and schedules a check. Rust returns Unimplemented
before inserting either row. Submitted spec edits that require approval
resets are outside this milestone.

See benchmarks/results/plan-{create,edit,specs}-cases.json and
m2-plan-write-*.log. Sequential orca-build invocations passed descriptor
export with --check, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (408 passed,
five ignored), cargo build --locked --release --bins --examples and
benchmarks/verify_plan_{edit,create,specs}.py using the pinned --source,
--go-binary and release --binary.

### Rollout reads and task history

The pinned Go server and Rust release passed 40 paired rollout cases
and 49 task run and log cases on separate PostgreSQL databases, plus 20
Connect-Web calls using JSON and binary protobuf. Checks include duplicate
IDs across projects, stage order, a removed environment, retry clocks,
release ranges, wildcard pagination, scoped permissions and empty audit
logs. The log fixture interleaves operations with identical timestamps,
includes nested commands, ignores an orphan reply and verifies an affected
row count of 9007199254740993. Fifteen plan, issue, comment and review
suites passed 407 cases and 68 web calls.

See benchmarks/results/{rollout-read,task-run-read}-cases.json and
m2-rollout-read-*.log. Sequential orca-build invocations passed API and
metadata descriptor exports with --check, cargo fmt --all --check,
cargo clippy --locked --all-targets -- -D warnings, cargo test --locked
--workspace (410 passed, five ignored), cargo build --locked --release
--bins --examples and benchmarks/verify_{rollout_read,task_run_read}.py
with the pinned --source, --go-binary and release --binary.

### BatchSkipTasks and BatchCancelTaskRuns

The Rust release and pinned Go server passed 24 paired skip cases, 21
paired cancellation cases and eight JSON and binary web calls. Seventeen
related suites passed 496 cases and 88 web calls. The fixtures compare
RPC and REST responses, audit payloads, task state and notification
claims. They check skip time freshness and omit request timing metadata.
PostgreSQL LISTEN observed the signal for a running attempt. Cancellation
preserved a concurrent DONE status. A blocked skip detected a newly
committed attempt. A synthetic trigger failure rolled back both task
updates and preserved the delivery record. The deferred creation fixture
also confirmed that the linked issue reached DONE.

Sequential orca-build invocations passed both descriptor exports with
--check, cargo fmt --all --check, cargo clippy --locked --all-targets
-- -D warnings, cargo test --locked --workspace (410 passed, five
ignored), cargo build --locked --release --bins --examples and
benchmarks/verify_{task_skip,task_run_cancel}.py with --source,
--go-binary and release --binary. See benchmarks/results/m2-task-skip-*.log
and {task-skip,task-run-cancel}-cases.json. No live delivery or worker
interruption was tested.

### Direct SQL plan check queue

The direct SQL insertion difference recorded at d2164eb is resolved
for queue persistence. Go and Rust both stored an AVAILABLE check with
ID 101 in the isolated create fixture. The release passed 40 creation
cases and 19 queue cases plus eight JSON and binary web calls. Eighteen
regression suites passed 502 cases and 92 web calls. Tests verify that a
running duplicate keeps prior results, a spec change replaces the active
version, a stale caller blocked by another edit preserves the previous
row, and a retry uses the current version and existing ID.

The fixtures suppress background claims on both PostgreSQL databases.
They do not measure worker execution. See benchmarks/results/m2-plan-queue-*.log
and {plan-queue,plan-create}-cases.json. Sequential orca-build invocations
passed descriptor export with --check, cargo fmt --all --check,
cargo clippy --locked --all-targets -- -D warnings, cargo test --locked
--workspace (410 passed and five ignored), cargo build --locked --release
--bins --examples and benchmarks/verify_{plan_queue,plan_create}.py
using --source, --go-binary and the release --binary.

### Database groups in the plan check queue

Against pinned Go and separate PostgreSQL databases, the release passed
42 creation cases, 24 queue cases and eight web calls. Nineteen regression
suites passed 540 cases and 100 web calls, including 38 database group
cases and eight web calls. The queue fixture excludes deleted and foreign
databases, rechecks group membership on retry and keeps the prior result
when no targets remain. The worker claim trigger still isolates queue
persistence. Selection of individual databases by a worker remains open.

Sequential orca-build invocations passed the API descriptor check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (410 passed and five ignored) and cargo
build --locked --release --bins --examples. See benchmarks/results/
m2-group-queue-*.log and plan-{create,queue}-cases.json from
benchmarks/verify_plan_{create,queue}.py with the pinned --source,
--go-binary and release --binary.

### Live plan check worker

Thirteen release cases and four Connect-Web calls passed against pinned
Go and separate PostgreSQL databases. A passive trigger recorded RUNNING
and terminal writes for both implementations. Fixtures cover stale
versions, empty plans, creation and release specs, missing and empty
groups, sampling by spec, missing sheets, missing databases, disabled
review rules and skipped row locks. A project with an overlapping ID
stayed archived and unclaimed. Twenty regression suites passed 568
cases and 100 web calls. These cases do not establish identical timing
or intermediate visibility to concurrent readers.

Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (410 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_plan_worker.py
with the pinned --source, --go-binary and release --binary. See
benchmarks/results/plan-worker-cases.json and m2-plan-worker-*.log.

### Plan check target and sheet reports

The pinned Go and Rust release workers passed 12 paired PostgreSQL cases
and four Connect-Web calls. They cover target lookup, missing instances,
deleted databases, selected unsupported engines, the 2 MiB boundary and
warning order. Another 21 suites passed 581 cases and 104 web calls.
These results do not measure SQL analysis or throughput.

Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (411 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_plan_reports.py
with the pinned --source, --go-binary and release --binary. Evidence is in
benchmarks/results/plan-reports-cases.json and m2-plan-reports-*.log.

### gh-ost directives on change sheets

The pinned Go and Rust release binaries passed 15 paired PostgreSQL
cases and four Connect-Web calls. Cases include BOM and case handling,
first match, comments, literals, incomplete markers, invalid JSON keys,
typed and duplicate flags, retries, audit records, worker failures,
unsupported engines and a committed edit with an unchanged prior check.
Other JSON syntax diagnostics and live migration behavior remain unverified.
Another 22 suites passed 593 cases and 108 web calls.

Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (412 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_plan_directive.py
with the pinned --source, --go-binary and release --binary. Evidence is in
benchmarks/results/plan-directive-cases.json and m2-plan-directive-*.log.

### Local plan check wakeup

The release verifier observed 12 paired RUNNING to DONE transitions
and four web calls against pinned Go and Rust on isolated PostgreSQL.
It required four successive completions within ten seconds for each
of CreatePlan, RunPlanChecks and UpdatePlan. The trigger counts distinct
transitions so an earlier DONE cannot satisfy a retry. This distinguishes
local wakeup from waiting for a five-second poll on every request.
It does not establish a latency target. Another 23 suites passed 608
cases and 112 web calls, including delayed locks and queue contention.

Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (412 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_plan_wakeup.py
with the pinned --source, --go-binary and release --binary. Evidence is in
benchmarks/results/plan-wakeup-cases.json and m2-plan-wakeup-*.log.

### Replica heartbeats and abandoned runs

On isolated PostgreSQL databases the pinned Go and Rust release binaries
passed 33 paired cases and four Connect-Web calls. Fixtures cover startup,
periodic sweeps, two active replicas without HA, missing and expired
owners, ownerless rows, recent heartbeats, terminal runs and approval
input versions. Both processes registered a UUID, refreshed its timestamp,
purged an expired row and removed their own heartbeat on graceful shutdown.
The test does not cover a forced process exit or full HA failover.

Another 24 suites passed 620 cases and 116 web calls. Actuator passed 36
cases and eight web calls. Login passed 79 cases, 31 REST cases and 24
web calls, retaining the known REST audit user-agent difference.
Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (412 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_plan_recovery.py
with the pinned --source, --go-binary and release --binary. Evidence is in
benchmarks/results/plan-recovery-cases.json and m2-plan-recovery-*.log.

### Metadata retention

Fourteen paired startup comparisons on isolated PostgreSQL databases
checked survivors in seven tables under normal conditions and with an
injected failure deleting expired web refresh tokens. Both backends kept
recent login attempts, removed idle OAuth clients with cascading codes
and tokens, and completed subsequent cleanup after the injected failure.
These fixtures exercise startup only. The hourly timer remains unverified.

Another 25 suites passed 653 cases and 120 web calls. Actuator passed 36
cases and eight web calls. Login passed 79 cases, 31 REST cases and 24
web calls with the previously recorded REST audit user-agent difference.
Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (412 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_retention.py
with the pinned --source, --go-binary and release --binary. Evidence is in
benchmarks/results/retention-cases.json and m2-retention-*.log.

### Post-commit approval finding

The pinned Go and Rust release workers passed 16 paired cases and four
Connect-Web calls. Database triggers record writes. The comparison checks
drafts, missing workspace settings, prior decisions, version zero, stale
and failed checks, existing rollouts, preserved metadata and races with
reruns, plan versions, approval decisions and labels. It checks the
finding and resulting issue reads. It does not verify automatic rollout.

The initial recovery regression exposed Go's 30-second replica cache.
The fixture now maintains a second heartbeat through a full cache window
before inserting abandoned work and verifies the next periodic scan.
The corrected recovery test and remaining suites ran against the same
release binaries. In total 26 regression suites passed 667 cases and
120 web calls. Actuator passed 36 cases and eight web calls. Login passed
79 cases, 31 REST cases and 24 web calls with the known REST audit
user-agent difference.

Sequential orca-build invocations passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (412 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_plan_finding.py
with the pinned --source, --go-binary and release --binary. Evidence is in
benchmarks/results/plan-finding-cases.json and m2-plan-finding-*.log.

### Licensed approval rules and replica cache

The licensed comparison ran benchmarks/verify_plan_rules.py with --source
against the pinned Go app with a temporary public key overlay and the Rust
test-only loopback server with the matching verification key. Twelve cases
and four web calls passed, including create targets, first matching rule,
multi-target selection, canonical labels, unavailable factors, fallback,
missing databases, instances and sheets. The test used the actual plan
worker. Production key handling and licensed production traffic were not
tested with this fixture.

The release regression set passed 27 suites with 683 cases and 124 web
calls, including the shared replica guard, unlicensed findings and
concurrent writes. Actuator passed 36 cases and eight web calls. Login
passed 79 cases, 31 REST cases and 24 web calls with the known REST
audit user-agent difference. The separate approval settings verifier
passed 17 cases and four web calls across its regular and test-key paths.

Sequential orca-build checks passed descriptor export with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (414 passed, five ignored) and cargo
build --locked --release --bins --examples. Evidence is in
benchmarks/results/plan-rules-cases.json and m2-plan-rules-*.log.

### Explicit change rollout creation

The Go and Rust release servers passed 41 paired PostgreSQL comparisons
and four Connect-Web calls. They cover direct and grouped changes, stage
filters, automatic pending attempts, stored approval aliases, denials,
drafts, issue completion, gh-ost flags, concurrent duplicates, stale
inputs and rollback after the second insert fails. A trigger holds
pending attempts for inspection. SQL execution is outside this test.

Another 27 suites passed 683 cases and 124 web calls. Actuator passed
36 cases and eight web calls. Login passed 79 cases, 31 REST cases and
24 web calls with the known REST audit user-agent difference. Approval
settings passed 17 cases and four web calls.

Sequential orca-build invocations passed both descriptor exports with
--check, cargo fmt --all --check, cargo clippy --locked --all-targets
-- -D warnings, cargo test --locked --workspace (414 passed, five ignored),
cargo build --locked --release --bins --examples and
benchmarks/verify_rollout_create.py with the pinned --source, --go-binary
and release --binary. See benchmarks/results/rollout-create-cases.json
and m2-rollout-create-*.log.

### BatchRunTasks

The pinned Go server and Rust release server passed 37 paired checks
and four Connect-Web requests on isolated PostgreSQL databases. Checks
include audit records, environment permissions, issue and release gates,
manual retries, microsecond storage of a nanosecond timestamp, prior
backup options, ledger reset and transactional rollback. Lock holders
committed competing attempts, a skip and an instance move. The fixture
also checks an unknown stored task type and a soft-deleted plan. ID
assignment order and the executor boundary are documented in decisions.md.

The other 28 rollout, plan, task, issue and review suites passed 724 pairs
and 128 web requests. Actuator passed 36 cases and eight web calls.
Login passed 79 cases, 31 REST cases and 24 web calls with the recorded
REST audit user-agent difference. Approval settings passed 17 pairs and
four web calls.

Sequential orca-build checks passed both descriptor exports with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (414 passed, five ignored), cargo build
--locked --release --bins --examples and benchmarks/verify_task_run_batch.py
with --source, --go-binary and --binary. Evidence is in
benchmarks/results/task-run-batch-cases.json and m2-task-run-batch-*.log.

### Database creation sheets and pending scheduler

The release servers passed 33 paired creation cases and four Connect-Web
calls covering all 14 enabled builders, environment fallback, admin source
and engine validation, duplicate sheets, sheet rollback and task insertion
failure. The PostgreSQL fixture compared stored statements, SHA-256 hashes,
tasks, linked issue state, replies and audits. It did not execute the SQL.

The scheduler fixture compared ten rows across six phases and four web
reads. It verified advisory lock contention, due dates, archived resources,
parallel waits and report times, release exclusion within and across plans,
the fallback poll and four consecutive wakeups within ten seconds per server.
The fixture blocks claims after promotion. See rollout-database-cases.json
and task-pending-cases.json under benchmarks/results.

Thirty regression suites passed 793 cases and 144 web calls, including
32 SheetService cases and 12 web calls. Actuator passed 36 cases and eight
web calls. Login passed 79 cases, 31 REST cases and 24 web calls with the
known REST audit user-agent difference. Approval settings passed 17 cases
and four web calls.

Sequential orca-build checks passed both descriptor exports with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (414 passed and five ignored), cargo build
--locked --release --bins --examples and verify_rollout_database.py and
verify_task_pending.py with --source, --go-binary and --binary. Build logs
are in benchmarks/results/m2-rollout-database-*.log.

### Release-backed rollouts

Go and Rust release servers passed 16 paired cases and four web reads or
writes for versioned, empty, missing, archived and declarative releases.
Verified stage filtering, group expansion, scoped instances, active and
deleted revisions, file order, approvals, retained snapshots and audits.
The workspace tests include a 500-file contiguous range. See
benchmarks/results/rollout-release-cases.json.

The other 34 suites passed 967 cases and 196 web calls. Actuator passed
36 cases and eight web calls. Login passed 79 cases, 31 REST cases and
24 web calls with the known REST audit user-agent difference. Approval
settings passed 17 cases and four web calls.

Sequential orca-build commands passed both descriptor exports with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (415 passed and five ignored), cargo build
--locked --release --bins --examples and verify_rollout_release.py with
--source, --go-binary and --binary. See m2-rollout-release-*.log.

### Automatic rollout after approval

On the pinned Go development build and Rust release binary in development
mode, verify_rollout_automatic.py passed 20 paired cases and eight JSON
and binary Connect-Web calls against separate synthetic PostgreSQL
databases. The comparison covers current and stale approvals, failed and
running reviews, a release replacing an old review, superseded findings,
human threads, heartbeat ownership, issue events and automatic task runs.
See benchmarks/results/rollout-automatic-cases.json.

Eight additional Rust checks held the plan advisory lock while changing
the check generation, draft flag, issue status, approval, review attempt,
thread state or review version, or injected a completion insert failure.
A sequence confirmed the fault fired. The old review and its open finding
survived the rollback. These checks do not establish identical crash
windows in the two implementations.

Sequential orca-build gates passed both descriptor checks, cargo fmt --all
--check, cargo clippy --locked --all-targets -- -D warnings, cargo test
--locked --workspace (415 passed, five ignored) and cargo build --locked
--release --bins --examples. Each verifier used --source, --go-binary
and --binary. The other 35 workflow suites passed 983 cases and 200 web
calls. Separate Actuator, Login and approval settings checks passed 36,
79 and 17 cases respectively. Login also covered 31 REST cases with the
known audit user-agent difference. See m2-rollout-automatic-*.log and
m2-rollout-automatic-regressions.json.

### Manual reviews

The debug comparison found that the missing group error and its audit
used plan check wording. RunReview now resolves the group in the plan's
project and reports the full target as in Go. A diagnostic probe also
identified a fixture trigger that held a superseding attempt across cases.
The verifier now drops it immediately after proving rollback.

Sequential orca-build checks passed both descriptor exports with --check,
cargo fmt --all --check, cargo clippy --locked --all-targets -- -D warnings,
cargo test --locked --workspace (415 passed and five ignored) and cargo build
--locked --release --bins --examples. With --source, --go-binary and
--binary, verify_review_start.py passed 19 paired cases and four Connect-Web
calls using isolated PostgreSQL metadata and development profiles.
Cases include REST, denial, a colliding issue ID, versions above 2^53,
draft and frozen plans, replacement during a held finding lock and
completion without SYNTAX. See benchmarks/results/review-start-cases.json.

The other 36 workflow suites passed 1,003 cases and 208 web calls plus
eight Rust-only automatic rollout guards. Actuator, Login and approval
settings passed separately. The Login REST audit user-agent difference
persists. See m2-review-start-regressions.json and m2-review-start-*.log.

### Task claims and HA grace

Ran verify_task_drift.py and verify_task_ha.py through orca-build with
--source, --go-binary and --binary on isolated PostgreSQL metadata.
Nine drift cases passed, including project collisions, unavailable
targets, environment overrides and a held task run lock. Seven stale
targets failed before started_at, without execution logs or delivery
claims. The archived instance and project remained unclaimed.

The real-time HA run matched all 14 attempt states. An extra synthetic
heartbeat held both servers above the replica limit. Each failed six
waiting attempts and recorded three new pipeline failure claims while
preserving a prior completion claim. First failure since PostgreSQL startup
was 634.86 s for Go and 644.88 s for Rust. This interval includes startup,
cached replica counts and periodic scans. The cause of the 10.02 s gap
has not been isolated. The unit test separately checks the 600 s threshold,
notification behavior and reset on success. No webhook was sent externally.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (416 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. The other 37 workflow suites passed 1,022
cases and 212 web calls plus eight automatic rollout guards. Actuator,
Login and approval settings also passed with the recorded REST audit
difference. See task-ha-cases.json, task-drift-cases.json and
m2-task-ha-regressions.json in benchmarks/results.

### PostgreSQL task session

Run benchmarks/verify_task_session.py with --source ../bytebase-source,
--go-binary pointing to the pinned development server and --binary pointing
to target/release/bytebase-rust. Two synthetic clusters hold matching
three-session advisory lock chains. The verifier compares the active query,
blocker and blocked session, normalizes process-specific fields and checks
that reads leave audit rows untouched. All 13 paired cases and four
Connect-Web calls passed. See benchmarks/results/task-session-cases.json.

The initial borrow check failed because a temporary parameter array
expired during the query. The first comparison also showed that Go
rejects DATABASE_UPDATE before admin lookup. The verifier now covers
that error separately and uses DATABASE_MIGRATE for live connections.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (416 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. See benchmarks/results/m2-task-session-*.log.

The 40 other workflow suites passed 1,066 cases and 220 web calls,
plus eight automatic rollout and two PostgreSQL transport guards.
Actuator, Login and approval settings passed with the previously recorded
REST audit user-agent difference. See m2-task-session-regressions.json.
The HA retry on this build matched final state with first failure at
638.33 s for Go and 643.38 s for Rust since PostgreSQL startup. The
timing difference remains unexplained.

### Task run rollback preview

Run benchmarks/verify_task_rollback.py with --source ../bytebase-source,
--go-binary pointing to the pinned development server and --binary pointing
to target/release/bytebase-rust. Debug and release each passed 24 paired
cases and four Connect-Web calls. An early fixture used jsonb_set on
db_schema.metadata, a json column. The fixture now casts before mutation.

Connect and REST returned matching restore statements. The harness
executed each server's output on a separate disposable PostgreSQL target.
DELETE restoration inserted the missing row, and UPDATE restoration
reset the changed balance from zero to 42. The comparison also covered
authorization, missing backup details, statement bounds, schema and table
lookup, identity columns, conflicting keys, quoting and item order.
Reads left audit logs empty. See benchmarks/results/task-rollback-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (416 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. See benchmarks/results/m2-task-rollback-*.log.

The remaining 41 workflow suites passed 1,079 cases and 224 web calls,
plus eight automatic rollout and two PostgreSQL transport guards.
Actuator, Login and approval settings passed with the recorded REST audit
user-agent difference. See m2-task-rollback-regressions.json.

### PostgreSQL migration prerequisites

Run benchmarks/verify_task_executor.py with --source ../bytebase-source,
--go-binary pointing to the pinned development server and --binary pointing
to target/release/bytebase-rust. Debug and release both matched seven
attempts on isolated metadata. Five failed after start and two remained
canceled, including one canceled by a trigger immediately after start.

The first migration logged baseline sync start and end with the owning
replica and admin lookup error. Four attempts with existing history
reported missing sheets or releases. The two projects reused attempt
ID 1. Three new failure claims preserved the existing completion claim.
The preexisting two changelogs remained unchanged and no audit records
were created. See benchmarks/results/task-executor-cases.json. This
fixture exercises failure before connecting to a managed target.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (416 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. See benchmarks/results/m2-task-executor-*.log.

The other 42 workflow suites passed 1,103 cases and 228 web calls
plus eight automatic rollout and two PostgreSQL transport guards.
Actuator, Login and approval settings passed with the existing REST
audit user-agent difference. See m2-task-executor-regressions.json.

### Managed PostgreSQL execution and restart

Run benchmarks/verify_task_pg.py and benchmarks/verify_task_pg_recovery.py
with --source ../bytebase-source, --go-binary pointing to the pinned
development server and --binary pointing to target/release/bytebase-rust.
Each server has its own metadata database and managed PostgreSQL cluster.

The initial Clippy run flagged an unnecessary borrow and an allocating
comparison. The first live attempt failed before executing any SQL because
the log table uses integer for task_run_id and the task run key is bigint.
Binding the parameter as bigint before assignment fixed this. The final
debug and release comparisons matched three cases and two Rust guards.

- A committed UPDATE changed 42 to 25. The next transaction changed 25 to
  10 before a constraint violation on its second statement rolled back
  both statements. The balance remained 25.
- BatchCancelTaskRuns interrupted a blocked query. Both servers returned
  CANCELED for the run, FAILED for the changelog and no new delivery
  claim. Command ranges, transaction events, results and audit counts
  matched. The verifier checks that the session disappears.
- Rust skipped 33 mixed sheets without executing their supported prefixes.
  The next eligible transaction rolled back after a trigger canceled
  the attempt between the command response and commit.

Two release recovery cases used advisory locks to block a metadata write
and killed only the managed fixture server processes. The blocked write
was forced to abort, and fixture heartbeats were aged two minutes before
restart. Both implementations preserved 42 after interruption before
commit and 22 after interruption following commit. Both failed the stale
attempt and left its changelog pending. This proves neither automatic
reconciliation nor exactly-once execution. See task-pg-cases.json and
task-pg-recovery-cases.json in benchmarks/results.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. See benchmarks/results/m2-task-pg-*.log.

The remaining 43 workflow suites passed 1,110 cases and 228 web calls
plus eight automatic rollout and two PostgreSQL transport guards.
Actuator, Login and approval settings passed with the existing REST
audit user-agent difference. See m2-task-pg-regressions.json.

### Authenticated GetTaskRun pilot

Run the following with the two release paths set to the measured binaries.
The pinned Go development executable was built with Go 1.27.5 and
-ldflags "-w -s". The Rust executable uses rustc 1.100.1 and
cargo build --locked --release --bins --examples.

```sh
~/.local/bin/orca-build python3 benchmarks/measure_task_read.py \
  --source ../bytebase-source --go-binary "$GO_BINARY" --binary "$RUST_BINARY"
```

The raw files task-read-before.json and task-read-pilot.json in
benchmarks/results record the source pin, binary digests, host, PostgreSQL
16.16 database sizes, individual request timings and memory observations.
The baseline is 8d21ba4. The second file records the same parent and
the SHA-256 of the candidate source diff measured before commit.
The script ran on AlmaLinux 10.2 x86_64 with an i5-8500T and 15.1 GiB RAM.

Each trial starts one server, waits one second after health, then runs
50 warmup and 500 timed GetTaskRun calls. Five pairs alternate order.
The serial client opens a new HTTP connection for every Connect JSON
request, checks the full response against the first successful read and
verifies no audit records. The synthetic dataset contains nine attempts.
Each server uses its own metadata database cloned from the same bootstrap.
PostgreSQL stays warm across trials. Go uses --ha and PG_URL. Rust uses
BYTEBASE_METADATA_URL and a loopback listener. Both use development mode
and their default caches and connection pools, capped at 50 connections
for Go and four pooled connections for Rust. The execution worker opens
a separate listener only for available work.

Linux smaps_rollup supplies RSS and PSS. Sampling runs every 25 requests
and checks for child processes. No child was observed. Sampled peaks
can miss transients. The shared cgroup also includes non-server work,
so its raw readings are excluded from app totals. The client, PostgreSQL
and compiler are separate processes. No browser or managed engine was
needed for this metadata read. CPU time comes from /proc ticks. Throughput
includes sample collection. Latencies time individual calls only.

These are medians across five trials. The last column is
100 × (Go − Rust) / Go using the second pair of builds. Negative latency
or memory values indicate regression. Negative throughput means higher
Rust throughput. Raw trial ranges are recorded for every metric.

| Metric | Go before | Rust before | Go after | Rust after | Difference % |
|---|---:|---:|---:|---:|---:|
| requests per second | 683.04 | 366.85 | 686.10 | 781.39 | -13.89 |
| cpu ms per request | 1.02 | 0.86 | 1.02 | 0.48 | 52.94 |
| idle pss kib | 342377.00 | 20351.00 | 339398.00 | 20572.00 | 93.94 |
| median pss kib | 376096.00 | 25345.00 | 374078.00 | 25495.00 | 93.18 |
| sampled peak pss kib | 392894.00 | 25345.00 | 391886.00 | 25511.00 | 93.49 |
| idle rss kib | 343948.00 | 22340.00 | 340940.00 | 22580.00 | 93.38 |
| median rss kib | 377746.00 | 27304.00 | 375620.00 | 27460.00 | 92.69 |
| sampled peak rss kib | 394544.00 | 27304.00 | 393428.00 | 27476.00 | 93.02 |
| p50 us | 1351.00 | 2681.00 | 1349.00 | 1247.00 | 7.56 |
| p95 us | 1565.00 | 2979.00 | 1588.00 | 1450.00 | 8.69 |
| p99 us | 1657.00 | 3079.00 | 1729.00 | 1519.00 | 12.15 |

All 10,000 measured responses passed. Median Rust PSS rose by 150 KiB
between measurements and median Rust throughput increased from 367 to
781 requests/s. The Rust server implements a smaller set of features.
The comparison cannot establish production savings or whole-backend parity.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and release build passed through orca-build. The real Go
store principal probe passed 40 membership and 24 metadata JSON cases
with the Go helper compiled using -p=1. See m2-task-perf-principals.json.

The 53 regression suites passed 1,459 cases and 336 web calls.
Actuator, Login and approval settings also passed with the previously
recorded REST audit user-agent difference. See m2-task-perf-regressions.json.

### PostgreSQL lock timeout and DML

Run benchmarks/verify_task_pg_retry.py with --source ../bytebase-source,
--go-binary pointing to the pinned development server and --binary pointing
to target/release/bytebase-rust. Each isolated PostgreSQL target uses
a 250 ms lock timeout. The project permits two retries.

All five debug and release comparisons passed. The first transaction
inserted and deleted rows. A subsequent duplicate key violation rolled
back a deletion without retry. A held row lock exhausted both retries
and rolled back the preceding insert each time. Releasing the lock
after the next run's first rollback allowed one retry to commit. A
replica signal during the final retry delay canceled that attempt.
The harness compared target rows after every run and all command logs,
changelog states, attempt results and delivery claims. See
benchmarks/results/task-pg-retry-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. See benchmarks/results/m2-task-retry-*.log.

On the retry build, the HA fixture first observed failure at 638.24 s
for Go and 613.29 s for Rust since PostgreSQL startup. The final states
matched. In earlier runs the order was reversed. These wall times include
startup, polling and cached replica counts. They do not establish equal
scheduler timing.

The other 53 regression suites passed 1,459 cases and 336 web calls.
Actuator, Login and approval settings passed with the existing REST
audit user-agent difference. See m2-task-retry-regressions.json and
m2-task-retry-ha.json for the timing sample.

### Review runs without synchronized schema metadata

Run benchmarks/verify_review_unsynced.py with --source ../bytebase-source,
--go-binary pointing to the pinned development server and --binary pointing
to target/release/bytebase-rust. Four paired debug cases and five release
cases passed. The worker reported FAILED_PRECONDITION for unsynced
PostgreSQL and MySQL targets, preserved the approval input version above
the JavaScript safe integer range and left open threads unchanged.
A mixed-engine sample included one ClickHouse target and four unsynced
databases. Both servers returned three error details and a remainder
count. The fifth case replaced a claim before completion and checked
the newer slot after a subsequent worker pass. Audit counts matched.
See benchmarks/results/review-unsynced-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially through orca-build. See m2-review-unsynced-*.log.

The remaining 54 regression suites passed 1,464 cases and 336 web calls.
Actuator, Login and approval settings passed with the existing REST
audit user-agent difference. See m2-review-unsynced-regressions.json.

### Rollout after thread resolution

Compared the pinned Go server and Rust release on isolated PostgreSQL.
verify_issue_comment_update.py and verify_rollout_automatic.py passed
32 and 25 paired cases respectively, with 12 Connect-Web calls and
eight additional Rust guards. The first resolution left a second thread
open. Resolving the last one created a task and repeating the request
created no duplicate. See issue-comment-update-cases.json and
rollout-automatic-cases.json under benchmarks/results.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially via orca-build. The 53 other regression suites passed
1,419 cases and 324 web calls. Actuator, Login and approval settings
passed with the known REST audit user-agent difference. Logs and summary
are in benchmarks/results/m2-thread-rollout-* and CI runs both extended
verifiers. The in-memory notification queue does not survive a restart.

### Draft review after commit

verify_issue_draft.py compared 24 cases and eight Connect-Web calls
against the pinned Go development server using isolated PostgreSQL.
Two blocked requests from the same creator returned the same ID with
review attempt zero. Two competing creators received 200 and 409.
Both implementations preserved a committed draft after a trigger
rejected the queue insert. A retry left it unqueued. A direct ClickHouse
review retained approval version 9007199254740993 through completion.
See benchmarks/results/issue-draft-cases.json. CI already runs this
verifier and archives the evidence.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples passed
through orca-build. The other 54 suites passed 1,458 cases and 332 web
calls. Actuator, Login and approval settings passed with the existing
REST audit user-agent difference. See benchmarks/results/m2-draft-review-*.

### Submission of database change drafts (2026-12-14)

The initial Go run produced a review completion after submission for a
target without an environment. Rust had stopped at pipeline validation.
Separating review resolution from task creation restored the event.
With an environment both backends produced an additional DONE event.
The comparison now waits for the full sequence in each case.

verify_issue_edit.py and verify_rollout_automatic.py passed 41 and 25
paired cases, 16 Connect-Web calls and eight Rust guards against the
pinned server on isolated PostgreSQL. The draft-only mask retained a
concurrent label change under lock. Stale, running and enforced failed
checks left draft state and activity untouched. Both scripts already run
in CI. See issue-edit-cases.json and rollout-automatic-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples passed
sequentially via orca-build. The other 53 suites passed 1,432 cases
and 328 web calls. Actuator, Login and approval settings passed with
the known REST audit user-agent difference. See benchmarks/results/m2-issue-submit-*.

### Draft submission with optional checks (2026-12-14)

verify_issue_edit.py passed 46 paired cases and eight Connect-Web
calls. A web fixture originally reused plan 121 after adding five cases.
Moving web plans to 301 and 302 removed the conflict. Both servers
rejected missing creation inputs, recorded approval for creation
without checks and kept failed and canceled checks from starting
rollout even where enforcement allowed submission. CI runs this
verifier and archives issue-edit-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (417 passed,
five ignored) and cargo build --locked --release --bins --examples
passed via orca-build. Another 54 suites passed 1,457 cases and 336
web calls. Actuator, Login and approval settings passed with the known
REST audit user-agent difference. See benchmarks/results/m2-issue-optional-*.

### PostgreSQL literal writes (2026-12-14)

verify_task_pg_retry.py passed nine cases on the pinned Go and Rust
servers against independent PostgreSQL targets. The same nested
transaction logs, affected row counts, changelog and delivery records
were observed. Duplicate keys rolled back a preceding UPDATE including
its NULL and boolean writes. The compound DELETE with a mismatching
predicate removed no rows. CI archives task-pg-retry-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (418 passed,
five ignored) and cargo build --locked --release --bins --examples
passed via orca-build. Another 54 suites passed 1,498 cases and 344
web calls. Actuator, Login and approval settings passed with the known
REST audit user-agent difference. See benchmarks/results/m2-task-literals-*.

### PostgreSQL transaction isolation (2026-12-14)

verify_task_pg_retry.py passed 13 cases against the pinned Go binary.
An AFTER UPDATE trigger on each isolated target recorded one read
committed, one repeatable read and two serializable updates. The final
failing transaction rolled back both its own changes and the trigger
write. Command ranges matched across BOM, CRLF, indentation and
multiple commands. CI archives task-pg-retry-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (419 passed,
five ignored) and cargo build --locked --release --bins --examples
passed through orca-build. Another 54 suites passed 1,498 cases and
344 web calls. Actuator, Login and approval settings passed with the known
REST audit user-agent difference. See benchmarks/results/m2-task-isolation-*.

### PostgreSQL autocommit (2026-12-14)

The first comparison found a missing zero in allAffectedRows on a
duplicate-key error. After fixing the response, verify_task_pg_retry.py
passed 17 paired cases with matching rows, isolation observations,
task logs, history and delivery claims. The update to 85 survived the
following failed insert in autocommit. A single timed-out autocommit
UPDATE retried once and left 87 unchanged. CI runs the extended
verifier and archives task-pg-retry-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,498 cases and 344 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-task-autocommit-*.

### Review target failures (2026-12-14)

verify_review_unsynced.py passed 13 paired cases. Missing instances,
deleted instances, noncanonical project scope and missing databases
returned UNKNOWN with matching status, audit and activity. A fourth
failure caused by unsynced metadata selected FAILED_PRECONDITION even
though only three reasons were displayed. Existing threads stayed
open. CI archives review-unsynced-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,510 cases and 344 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-review-targets-*.

### Draft SQL review replacement (2026-12-14)

verify_plan_specs.py passed 13 paired cases and four Connect-Web
calls. With both schedulers held by PostgreSQL triggers, approval
versions 22 through 24 matched across plan, check and review. A spec
edit replaced the running replica and a title edit preserved attempt
two. Releasing the review completed that attempt without creating
a draft task. CI archives plan-specs-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,514 cases and 340 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-plan-review-*.

### Submitted approval reset (2026-12-14)

verify_plan_specs.py passed 17 paired cases and four Connect-Web
calls. Submitted spec edits replaced decisions at approval versions
25 and 26 and preserved labels and risk. Repeating the edit created
no second activity. A PostgreSQL trigger rejected the approval write.
Both servers returned HTTP 500 with internal status and left plan,
issue, check, review and activity unchanged. The injected error probe
compares code and state only. CI archives plan-specs-cases.json.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,514 cases and 340 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-plan-reset-*.

### Submitted labels and removal of the last check target

Against pinned Go 746a8d401e9ecce10deec8e0069efe67660cef11 and separate
synthetic PostgreSQL databases, verify_issue_edit.py, verify_plan_specs.py
and verify_rollout_automatic.py passed 53, 18 and 25 paired cases,
20 Connect-Web calls and eight Rust guards. Debug comparisons first
exposed rollout with a failed check for an older approval input and
replacement of the previous review after all SQL targets disappeared.
Both are covered in the release comparisons. Current failed checks
still prevent rollout.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 52 suites passed 1,443 cases and 324 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-label-reset-*.

### Creator retry for submitted database changes

verify_issue_edit.py passed 69 paired cases and 12 Connect-Web calls
with pinned Go 746a8d401e9ecce10deec8e0069efe67660cef11, the release
Rust server and isolated PostgreSQL. Debug comparisons exposed a missing
Axum route, the missing-setting error prefix, project lookup before
audit and a rollout queue filter that rejected absent checks. The
release cases cover creator and administrator denial, draft and missing
inputs, REST, current and stale findings, a blocking current failure
and concurrent label or generation replacement. Both races returned
CHECKING and created no task. The existing CI issue edit step runs
the new comparisons and archives the JSON.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,486 cases and 336 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-retry-approval-*.

### Review worker rollout requests

verify_review_start.py passed 25 paired cases and four Connect-Web calls
on pinned Go 746a8d401e9ecce10deec8e0069efe67660cef11 and Rust with
isolated PostgreSQL. Both produced one task and closed the issue after
resolving the last finding with no check, a stale failure or a successful
check. A current failure, open user thread or pending approval kept
the issue open with zero tasks. CI runs this suite and archives its JSON.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,536 cases and 344 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-review-handoff-*.

### Queued review with an outdated approval version

verify_review_start.py passed 28 paired cases and four Connect-Web
calls with Go 746a8d401e9ecce10deec8e0069efe67660cef11 and Rust on
separate PostgreSQL metadata stores. Both retained the queued version
on success and target failure. The outdated flag remained set. An
already resolved superseded finding held by another transaction
did not delay completion. Prior error fields disappeared on success.

Both descriptor checks, cargo fmt --all --check, cargo clippy --locked
--all-targets -- -D warnings, cargo test --locked --workspace (420 passed,
five ignored) and cargo build --locked --release --bins --examples passed
via orca-build. Another 54 suites passed 1,536 cases and 344 web calls.
Actuator, Login and approval settings passed with the known REST audit
user-agent difference. See benchmarks/results/m2-review-stale-*.

The original gate sequence took 38m38s wall time from descriptor
verification to the final verifier. Release compilation took 11m37s,
the focused release review suite 19s and all 58 local release suites
24m25s in total. CI 49175866202 took 1h12m22s on the preceding
published 8bd3d1c. These are separate revisions.

### PostgreSQL statement ranges, retries and interruption

With Go 746a8d401e9ecce10deec8e0069efe67660cef11 and separate synthetic
metadata and PostgreSQL targets, compare ordinary text including Unicode,
doubled delimiters, quoted identifiers, decimals and a final command
without a terminator. Compare original byte ranges, affected rows,
commit and rollback logs, cancellation, retries and plan deliveries.
After process termination before transaction commit the target retained
42. After commit it retained 22. Between autocommits it retained 23.
The target trigger observed only the two committed writes over all
three phases. Each abandoned task failed and its changelog stayed
pending. No recovery guarantee is inferred outside those windows.

Using orca-build and one target tree, cargo check --locked --bin
bytebase-rust took 42s. Six focused executor tests took 48s with
compilation. The debug build took 51s. The three task_pg verifiers
took 3m12s for 30 paired cases and four Rust guards.

The frozen integration ran both descriptor checks, fmt, clippy with
warnings denied, locked workspace tests (422 passed, five ignored)
and one locked release build of binaries and examples (11m32s).
The 12 affected release suites took 4m42s for 274 paired cases,
36 Connect-Web calls and four Rust guards. Elapsed time from the
first descriptor check to the final local verifier was 17m35s.
The earlier 38m38s checkpoint included 58 suites and debug work,
so these durations cover different scopes. Full CI for the new
revision is pending. See benchmarks/results/m2-task-text-*.

### Multiple writes in one rollback preview

Against Go 746a8d401e9ecce10deec8e0069efe67660cef11,
verify_task_rollback.py passed 39 release cases and four Connect-Web
calls. The harness applied the generated SQL on isolated PostgreSQL
targets. The deleted row returned, both updated columns were restored
and a later change in another column survived. Tests include CRLF,
Unicode positions, quoted identifiers, nested comment delimiters,
truncation, search path shadowing and alternative keys. No preview
request added an audit entry. The app never runs generated SQL.

Two incremental iterations checked the shared grammar and then catalog
resolution. The latter passed 12 focused Rust tests. Debug differentials
took 155s across both iterations. The frozen gate ran both descriptor
checks, fmt, clippy, locked workspace tests (425 passed, five ignored)
and a single release build of binaries and examples (11m32s) via
orca-build. Ten affected suites took 4m13s for 231 paired cases,
44 Connect-Web calls and four Rust guards. Integration took 17m17s
locally. Full CI remains pending. See benchmarks/results/m2-rollback-sheets-*.

### Independent PostgreSQL attempts

Go 746a8d401e9ecce10deec8e0069efe67660cef11 and Rust both kept
two synthetic target sessions blocked through a wrong-project signal
and a denied cancellation. Canceling one released capacity for the
third task before the remaining lock was released. Final balances
were 42, 12 and 13. Per-attempt log order, changelogs, deliveries
and two audit entries matched. In a separate crash both transactions
rolled back and both runs failed after heartbeat expiry without replay.
The two-attempt bound is a Rust resource choice. Throughput at
higher concurrency remains unmeasured.

The incremental run passed 12 focused tests and three debug suites
in 94s of differential time. With orca-build, both descriptors,
fmt, clippy and locked workspace tests passed (425 passed, five
ignored). One release build took 11m35s. Thirteen affected suites
took 6m38s for 285 paired cases, 36 Connect-Web calls and four Rust
guards. Local integration took 19m28s. See benchmarks/results/m2-task-concurrent-*.
Full regression on the new SHA is pending. The preceding run 49186521568
passed for cea0730 from 00:40:06 to 01:44:46 UTC on December 14.

### SQL editor upgrade path

The history harness against Go 746a8d401e9ecce10deec8e0069efe67660cef11
passed 107 paired cases and 24 JSON and binary Connect-Web calls in
both debug and release. It checks project and wildcard permissions,
private reads after a list grant, next-page tokens, filters, unchanged
history rows and zero audit entries. Two extra Rust checks require
workspace membership of the requested project when reading by ID.
These checks cover the documented divergence on both RPC services.

The incremental check took 17s, two focused Rust tests including
compilation took 65s, the debug build took 64s and the affected debug
suite took 7s. With orca-build, both descriptors, fmt, clippy and the
workspace tests passed (427 passed, five ignored). One release build
took 11m35s. Seven affected release suites took 87s for 360 paired
cases and 84 Web calls. Integration took 14m35s locally. See
benchmarks/results/m2-history-upgrade-*. Full CI remains pending.

### Review completion, rollback and retry

Against Go 746a8d401e9ecce10deec8e0069efe67660cef11 an interrupted
completion left issue 301 RUNNING and its finding open while issue
302 finished. After replica loss, synthetic heartbeat expiry and
restart, GetReviewRun returned FAILED with code 2. RunReview advanced
the attempt once, retained approval version 9007199254740993 and
produced a single completion. Both servers matched on audit records,
thread state and absence of draft rollout tasks.

An injected automatic completion error now has a paired comparison.
Both servers retained the new RUNNING claim at version 7 and rolled
back the thread update. The previous Rust path restored a DONE slot
at version 6. Seven Rust writer guards still check stale inputs. The
inline fallback for groups and gh-ost is outside this comparison.

Four debug suites took 61s. Both descriptors, fmt, clippy and locked
workspace tests passed (427 passed, five ignored) via orca-build.
One release build took 11m34s. Fifteen affected release suites took
4m43s for 371 paired cases, 68 Web calls and seven Rust guards.
Integration took 17m42s locally. See benchmarks/results/m2-review-restart-*.
Full CI for the combined changes remains pending.

### PostgreSQL commit failures

Go 746a8d401e9ecce10deec8e0069efe67660cef11 and Rust both rolled
back an earlier balance update on deferred foreign key failure. They
accepted a transfer followed by its parent in READ UNCOMMITTED.
One held lock exhausted the retry policy. Releasing another after
the first failure allowed exactly one committed transfer. A sequence
recorded six write attempts across the four cases. The two servers
matched on errors, transaction events, delivery, changelog and zero
audit rows. Unknown outcomes during network failure remain untested.

Seven focused Rust tests passed and two debug suites took 156s.
Via orca-build, both descriptors, fmt, clippy and workspace tests
passed (428 passed, five ignored). One release build took 11m33s.
Ten affected suites took 4m48s for 165 paired cases, 24 Web calls
and four Rust guards. Local integration took 17m42s. Full CI remains
pending. See benchmarks/results/m2-task-commit-*.

### Database issue decisions through cancellation

Compared Go 746a8d401e9ecce10deec8e0069efe67660cef11 with Rust using
isolated PostgreSQL. The decision suite passed 38 paired cases and 16
Connect-Web calls. It checks role and editor restrictions, stale votes,
batch rollback, failed post-commit activity, audit and a final vote that
creates a rollout and reaches a blocked PostgreSQL task. Both servers
accepted cancellation. Two blocked queries survived a listener disconnect
and received cancellation after reconnect. Messages during a disconnect
are still a gap. Final grant activation is outside this checkpoint.

Debug comparisons consumed 70s including an initial mismatch on empty
batches. The corrected route matches the Go error before handler dispatch.
Both descriptor checks, fmt, clippy and workspace tests passed via
orca-build (429 passed, five ignored). Local integration took 26m03s
including 11m43s for one wrapped release build and 10m53s for 29 affected
suites (787 paired cases, 140 Web calls, 11 Rust guards). Full CI is
pending. See benchmarks/results/m2-vote-cancel-* for hashes and timings.

### Access and role grant completion

The pinned Go server and Rust agreed on 51 issue decision cases and
16 Web calls including relative and fixed expiry, missing principals,
failed activation and closure, conditional binding merges and a concurrent
policy writer. Debug fixtures originally reused the blocked task's issue
ID for a missing grant. Moving that case to its own issue preserved both
scenarios. Both descriptors, fmt, clippy and workspace tests passed via
orca-build (430 passed, five ignored). Local integration took 17m43s,
including an 11m41s release build and 4m19s for 16 suites with 607 paired
cases, 136 Web calls and seven Rust guards. See benchmarks/results/m2-grants-*.
Full CI remains pending. Grant creation and retry finding are still open.

### Wait for rollout activity after approval retry

In run 49206521146, Go had committed issue 409 as DONE while its status
comment was still absent. Rust had both writes. Wait for DONE and exactly
one OPEN to DONE activity on the same project and issue before comparing
the entire reply, audit and persisted state. The existing bounded polling
deadline is unchanged. The affected issue edit and decision suites passed
120 paired cases and 28 Web calls in 28 seconds with the unchanged 6dfd052
release binary. The original CI failure remains recorded.

### Statement report prerequisites and empty PostgreSQL summaries

Compared against Go 746a8d401e9ecce10deec8e0069efe67660cef11.
The 19 report cases and four Web calls cover the schema and source
errors and two successful constant projection sheets. Go returns
an empty changedResources object and no statement types. The worker
defers unrecognized sheets. The reports do not estimate DML.

Both descriptor checks, fmt, clippy and Rust tests passed via orca-build
(431 passed, five ignored). Integration took 17m48s including 11m43s
for release and 4m44s across 16 suites, 359 paired cases, 76 Web calls
and 11 Rust guards. One debug task test timed out waiting for delivery
for plan 1. A diagnostic-only change now captures the backend and state.
The unchanged debug binary passed on retry and release passed. The
original timeout remains unexplained. Full CI is pending.
See benchmarks/results/m2-pg-reports-*.

### Synchronized syntax review and replica fixtures

Run 49209859376 took 32m50s and failed identity. A bootstrap heartbeat
can survive shutdown, though the CI database was unavailable for direct
inspection. After clearing only the exited bootstrap records, actuator,
login, task_pg and plan_wakeup passed in 63s on the d4c5657 release
(130 cases, 36 Web calls, four Rust guards). Live multi-replica fixtures
are populated after cloning. Full verification of the fix is pending.

Against Go 746a8d401e9ecce10deec8e0069efe67660cef11, review_restart
passed six paired snapshots and nine Rust deferral guards. An interrupted
completion left the prior thread open. A sibling finished, restart
reaped the abandoned owner, and retry resolved the finding with one
completion event. Both servers agreed on audit and task effects.

The frozen integration took 18m10s via orca-build. Both descriptor
checks, fmt, clippy and workspace tests passed (431 passed, five ignored).
One release build took 11m44s. Sixteen affected suites took 4m37s
of verifier time with 446 paired cases, 88 Web calls and 16 Rust guards.
This covers direct synchronized constant projections under an explicit
syntax-only policy. General SQL analysis and full CI remain pending.
See benchmarks/results/m2-syntax-reviews-* and review-restart-cases.json.

### PostgreSQL dispatch, predicates and review policies

The first successful split run 49213845303 (e1c5ff1) took 35m08s.
Sequential run 49198793868 (aff1a51) took 66m46s. These are different
revisions and runners, not a controlled runtime benchmark. The probes
job was added after the measured run. See m2-sql-dispatch-ci-base.json.

With Go 746a8d401e9ecce10deec8e0069efe67660cef11, debug checks covered
102 paired cases in 91s. The frozen integration took 22m via orca-build.
Both descriptor checks, fmt, clippy and workspace tests passed (432
passed, five ignored). One release build took 11m45s. The 25 affected
suites took 8m27s of verifier time for 567 paired cases, 72 Web calls and
38 Rust guards. OIDC and LDAP used the existing pinned Go binary.
Full regression on the published revision is pending.

The release retry fixture now goes through BatchRunTasks. Both servers
agreed on 28 audits, 160 task log events, lock retries, cancellation,
rollback and managed rows in 17s. The prior 24-case direct queue fixture
took 127s in the grant integration. This measures the combined fixture
and dispatch change. Polling remains exercised by other execution and
crash suites. Review restart compared 12 snapshots across unsupported
engines, project syntax-only, inherited workspace and default rules,
with 27 deferred rows checked separately. See m2-sql-dispatch-*.

### PostgreSQL prior backup, preview and crash recovery

CI 49218340100 passed on 3c4d102 in 26m39s compared with 35m08s on
e1c5ff1. Both runs included the ten-minute HA grace check. The observed
difference includes runner variation and different workloads. See
benchmarks/results/m2-pg-backup-ci-base.json.

The local integration against Go 746a8d401e9ecce10deec8e0069efe67660cef11
took 19m04s from the first descriptor check through the last of 18
affected suites. Both descriptor checks, fmt, clippy and workspace tests
passed (433 passed, five ignored). One release build took 11m42s.
Verifier time was 4m55s for 414 paired cases, 52 Web calls and 12 Rust
guards. The extra crash verifier then passed one paired case in 16s on
the same binary. Full CI for this integration is pending.

The initial debug denial case used a project owner and returned 200
on both servers. Removing the seeded binding gave 403 on both and
created no task run. With owner access, both servers cleared the
pending skip flag at promotion and honored a skip already persisted
on an available run. Missing metadata and unavailable archive schema
stopped before history creation. UPDATE and DELETE copied the original
row with a task comment. Only generated timestamp prefixes were
normalized after validating them against the local clock. Applying
each preview on isolated targets restored the original rows.

A separate crash test interrupted the completion log after the archive
was committed. Each restarted server failed the abandoned attempt and
preserved the single original archive without applying the update.
See m2-pg-backup-*, task-executor-cases.json, task-pg-backup-cases.json
and task-backup-restart-cases.json in benchmarks/results.

## PostgreSQL batch archives (2026-12-14)

The frozen local run took 18m40s from descriptor verification through
the last differential. Both descriptor checks, formatting, strict Clippy,
workspace tests (434 passed, five ignored) and the release build passed.
The build took 11m45s. The 20 affected verifiers used one release binary
and the pinned Go server for 5m22s of checks across 419 paired cases,
52 Web calls and 12 Rust guards. Full CI is pending for this revision.

The first debug cancellation comparison caught missing statement context
in the Rust backup error. After restoring it, both servers reported
CANCELED and retained the prior copy. A missing second table produced
42P01 without changing live rows or adding history. Successful copies
preserved statement ranges and rollback restored both tables. Fixtures
validate timestamped archive names before comparing normalized values.
See benchmarks/results/m2-multi-archive-* and task-archive-batch-cases.json.

## Review findings and wire types (2026-12-14)

On base d93d0e6 the first check caught an unsupported LowerHex conversion.
Using the existing hex encoder produced the same fingerprint as the Go
server. The first debug verifier requested only the default ten comments.
Requesting 100 and asserting the absence of a next page covered the entire
history. The same debug binary then passed all 13 cases in 20 seconds.

Both descriptor checks, fmt, strict Clippy, the workspace (436 passed,
five ignored) and release build passed. The frozen integration took
22m01s including a first release build of 13m00s reported by Cargo
and 6m26s of affected checks. The 21 suites ran 687 paired cases,
164 Connect-Web calls and 43 Rust guards. GetAuthenticationInfo retained
the six documented differences in auth-info-summary.json. The remaining
20 suites passed. Full CI remains pending.

The new verifier compares duplicate and merged findings, movement and
priority changes, stale roots, event order, private fingerprints, audit
and comment APIs. It also interrupts posting before the completion event,
checks rollback, verifies heartbeat expiry and retries on both servers.
See benchmarks/results/review-findings-cases.json and m2-review-findings-*.

The 12 generated files matched the original SHA-256 manifest in debug
and release. Retiring 47 superseded local artifacts freed 9.81 GiB.
The pinned Go server and both current Rust binaries retained their hashes.
The first build includes the new crate. Measure reuse on later edits.

## Engine-specific review findings (2026-12-14)

With the generated crate reused on base 6e33be4, the first incremental
check took 2.68s, focused tests 36s and debug build 36.87s. The second
edit included ALTER TABLE and passed 26 paired cases in 25s. The frozen
integration ran from 13:46:00 to 14:02:44 UTC+7. Both descriptors, fmt,
strict Clippy (7.90s), workspace tests (438 passed, five ignored) and
release build passed. Cargo reported 10m01s versus 11m45s before the
split and 13m00s on the first split build. These are separate edits,
so the difference is an observation, not a controlled benchmark.

All 17 affected suites passed in 5m28s using the same binaries, with
480 paired cases, 92 Web calls and 43 Rust guards. Full CI is pending.
The expanded review fixture covers sorted targets, changed target
membership, P0 advice, repeated operations, shared and differing NULL
advice, grouping multiple drop codes, PostgreSQL keyword quoting and
engine-specific ranges on ALTER TABLE. It also exercises the interrupted
completion and retry. See m2-engine-reviews-* and review-findings-cases.json.

### First PostgreSQL history on simple public schemas

The first two-table comparison exposed a dump ordering difference. The
Go dump places each primary key immediately after its table. After the
correction, all seven cases matched in 47s on debug and 45s on release.
The fixture compares the stored schema, raw dump, catalog configuration
and managed rows. It holds a competing schema write, injects history and
changelog failures and interrupts the worker after a durable history write.
Heartbeat expiry fails the abandoned run without applying its DML.

Both descriptor checks, formatting, strict Clippy, workspace tests
(438 passed, five ignored) and release compilation passed. Release
compilation took 10m05s. The same binary passed 21 affected suites in
6m07s with 426 paired cases, 52 Web calls and 12 Rust guards. Local
integration took 17m20s including gates. Full CI is pending. See
m2-baseline-* and task-baseline-cases.json under benchmarks/results.

### Versioned PostgreSQL releases

The eight paired debug cases ran in 21s. After extracting the revision
write into its own method, release took 17s for the same fixture with
byte-identical evidence. The comparison includes permission denial,
audit, log entries, a failure in the second file, retry, an already
applied release, injected revision and history errors, cancellation
under a row lock and restart between a managed commit and a revision
write. After heartbeat expiry the second file's data remained visible,
only the first revision existed and the abandoned task failed.

Both descriptor checks, formatting, strict Clippy, workspace tests
(438 passed, five ignored) and a single 10m05s release build passed.
All 14 affected suites passed in 4m43s with 255 paired cases, 28 Web
calls and five Rust guards. Local integration took 16m54s. See
m2-versioned-* and task-versioned-cases.json under benchmarks/results.
CI 49229644231 spent 14m13s on rollout and 5m46s on probes. Fourteen
plan verifiers now run on the probes runner with the same commands and
server artifacts. The timing effect and full CI are pending.

### Mixed PostgreSQL DDL and DML

The initial 16.16 integration took 16m17s with a 10m05s release build
and 5m02s for 15 suites (265 paired cases, 28 Web calls, five guards).
The ten DDL cases check stored schema and SQL, statement boundaries,
audit, rollback, a partially committed autocommit sheet, type modifiers
and restart after ALTER TABLE. See m2-pg-ddl-* and task-ddl-cases.json.

CI 49237552893 failed at baseline case three on bb87e1a. The Go catalog
included notNullConstraintName on two columns. The original Rust reader
omitted the field. The new fixture also exercises an explicitly named
constraint. On the corrected revision both descriptor checks, formatting,
Clippy and workspace tests passed (439 passed, five ignored). Cargo
reported 10m03s for release. With one Rust binary and the pinned Go
binary, task_baseline, task_ddl and task_versioned passed 25 paired
cases on 16.16 in 82s and the same 25 on 18.7 in 80s. The PostgreSQL 18
release outputs matched debug byte for byte. The earlier 15-suite run
predates the fix. Full CI is pending. See m2-postgres18-*, the updated
task-baseline-cases.json and pg18-task-baseline-cases.json.

### Explicit PostgreSQL database synchronization

The first debug comparison exposed extra stored audit records on the
Rust side. Neither sync RPC opts into audit in the pinned descriptor.
After correction, PostgreSQL 16.16 passed 19 paired cases with eight Web
calls in 21s. PostgreSQL 18.7 passed the expanded 20 cases with eight Web
calls in 53s, including a process kill while writing db_schema. The
differential checks permission failures, owner scope, batch preflight,
projection ordering against a concurrent writer, retention of config,
async errors, restart and explicit resubmission. Stored sync history
and changelog counts stayed zero.

The focused Rust run passed 54 tests and ignored two. Both descriptor
checks, formatting, strict Clippy and workspace tests passed (439 passed,
five ignored). The earlier debug build preceded the audit correction.
The recorded second debug build used the same target and Go reference.

The initial release took 13m09s. Database sync passed 20 paired cases
and eight Web calls in 53s. Database writes and reads passed in 8s and
6s respectively. The schema verifier then found a different error for
a retired instance without an ADMIN source. Rust rejected the target
before resolving the missing source. The corrected worker continues
to skip deleted instances. Lazy reads check for a missing ADMIN source
before refusing to connect to a retired target. The remaining checks
moved to the combined instance and database revision.

[CI 49244262426](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49244262426)
passed on fd14e04 in 25m11s. Build took 11m54s, probes 10m23s,
rollout 13m06s, identity 12m02s, HA 11m55s and catalog 12m20s.
This is the revision before the new sync endpoints. The next workflow
assigns the database sync verifier to probes and the instance verifier
to identity. Both consume the common server artifacts.

### Instance discovery and database refresh scheduling

The schema and metadata verifiers passed 15 and 31 cases respectively
after the retired instance correction. The combined debug run then
identified three additional differences. Go rejects a batch with no
parent and no targets during IAM resolution. It renders the PostgreSQL
role expiry with the local offset. The first dispatch sees a cached
replica count of one even with three live heartbeats. The corrected
debug server passed 21 instance cases in 50s and 22 database sync cases
in 112s with eight Web calls each. The versioned release verifier
observed two distinct committed projection timestamps on a rejected
history insert and verified that task state and history did not change.

On the combined revision the descriptor checks, fmt, strict Clippy and
workspace tests passed (440 passed, five ignored). The local integration
ran from 16:04:58 to 16:32:39 UTC+7, or 27m41s. Cargo reported 13m11s
for release. All 26 affected verifier commands completed in 10m35s with
804 cases, 168 Web calls and 38 Rust guards. Auth info retains six
reviewed differences among its 60 cases for wrong-type, duplicate,
unfinished, empty, truncated and abruptly closed requests. The other
25 verifiers passed. Instance discovery, database sync and versioned
release produced byte-identical debug and release records. The original
release omitted the replica guard and is superseded by this run.

See m2-sync-scheduling-*, database-sync-cases.json, instance-sync-cases.json
and task-versioned-cases.json under benchmarks/results. The timing JSON
includes earlier incremental builds. The full CI matrix is pending.

### Periodic PostgreSQL scheduling and worker interruption

All three debug comparisons used the pinned Go server at
746a8d401e9ecce10deec8e0069efe67660cef11 with SHA-256
`61105668263fc64066bf6316d881a070b959342718b3148bee438983b2e9445d`.
The debug binaries were successive revisions before integration.

| Debug verifier | Seconds | Result | Rust executable SHA-256 |
| --- | ---: | --- | --- |
| `task_ha --periodic` | 917 | 14 HA cases and one periodic scan | `37267c73edaf2ee80115cc67a3d2f9c7ea21db37e713df68305649e6b681a296` |
| `task_pg_backup` | 18 | 8 cases and one Rust guard | `de1b705605fc8a5ffe62dcf96eab6b2d4e9fea088f23b4559f546b7c3c16a284` |
| `plan_check_cancel` | 27 | 16 cases and four Web calls | `903a94da62ccb58ede203b3d7050381905db020633ea6b1940b86584225a413b` |

The debug fixture in `benchmarks/results/periodic-sync-cases.json`
records the catalog growing from 262 to 263 databases and the two
due schema refreshes. The 257 future entries cross the page boundary.
CI runs this timer on the release executable in the HA job.

The preceding sync-scheduling revision `a8bfe7b` passed all seven jobs in
[run 49255380706](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49255380706)
in 26 minutes 43 seconds. Build took 13 minutes 16 seconds and the
longest differential lane took 13 minutes 16 seconds.

Local integration from descriptor checks to final verifier took 20m17s.
Clippy took 31s, workspace tests 2m15s (442 passed, five ignored),
release build 10m14s and 18 affected verifiers 7m13s (356 paired cases,
76 Web calls, five Rust guards). The earlier focused log covers the
periodic draft. The workspace log covers the combined revision.
See `benchmarks/results/m2-periodic-sync-{affected,timings}.json` for
suite counts, step times and executable hashes. The gate total in the
timing file includes development builds before the freeze.

### ReviewRun primary keys

Two initial debug comparisons stopped at attempt 23 because the fixture
lacked a public namespace and Go correctly emitted no PK101. Seeding
public confirmed the diagnosis. A second target without public and a
mixed group now check the original case explicitly. The final debug run
passed 38 cases, nine Rust guards and four Web calls in 25s. Incremental
check took 2s, six focused tests took 31s and debug build took 34s.

The integrated revision passed both descriptor checks, formatting,
clippy, 443 workspace tests (five ignored) and the release build.
Release compilation took 10m21s. The first verifier stopped before
server startup because the evidence directory was missing. After
creating it and checking the frozen input and executable hashes,
all 11 affected suites passed in 2m41s with 293 paired cases, 56
Web calls and 43 Rust guards. Timing records include the one-second
bootstrap failure. See `benchmarks/results/m2-review-keys-affected.json`
and `benchmarks/results/m2-review-keys-timings.json`.

[Run 49262877724](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49262877724)
passed all seven jobs for `d96242e` in 29m29s, including the release
periodic synchronization comparison. The build took 13m03s. The HA lane
shared the replica and periodic fixtures and took 16m12s.

### CheckRelease for versioned files

Two debug comparisons identified an extra audit write, missing source
diagnostics and parser configuration errors on constant projections.
The final debug comparison passed 87 ReleaseService cases and 32 Web
calls in 14s. It includes simultaneous VCS requests for one remaining
slot, project permission denial, scoped sheets, group ordering and
validation beyond the sample.

Local integration took 20m22s, including a 13m26s release build after
regenerating wire types. Both descriptor checks, formatting and clippy
passed. Workspace tests passed 443 with five ignored. Ten release
verifiers took 2m51s across 351 cases and 104 Web calls. Six malformed
authentication requests retained their recorded differences. Compare
`benchmarks/results/m2-release-check-affected.json` with the checked-in
auth-info summary. The timing file also includes earlier debug builds.

[Run 49268169087](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49268169087)
passed all seven jobs on `1784fa2` in 27m23s. The build took 11m02s
and the HA lane took 16m09s.

### Composite keys and dropped attributes

The final debug revision passed 11 focused tests and ten paired DDL
cases on each of PostgreSQL 16.16 and 18.7 in 22s and 20s respectively.
The builds took 3s for check, 37s for focused tests and 42s for debug.
Both versions reported the index expressions tenant then id, with
int4_ops then int8_ops. PostgreSQL 18 also preserved named NOT NULL
constraints.

The 17m02s local integration passed descriptor checks, formatting, clippy,
443 workspace tests (five ignored), a 10m21s release build and 10
affected suites in 5m28s. The suites compared 126 paired cases and
24 Web calls with five Rust guards. The release snapshots are in
`benchmarks/results/task-ddl-cases.json`. The last two task_ddl entries
in the debug timing log cover PostgreSQL 16 and 18 respectively.

### PostgreSQL write predicates and archive ranges

An initial unit assertion still treated incrementing a column as an
unsupported operation. It now checks the restored field list and
rejects a later function call in the same batch. The arithmetic debug
build passed 49 paired cases, four Web calls and four Rust guards in
57 seconds. After adding multiline and Unicode archive handling,
18 focused tests passed in 34 seconds. The debug build took 38 seconds
and the archive and preview comparisons took 23 seconds for 46 cases.

The build job in run 49273009952 spent 98 seconds on clippy, 204 on
workspace tests and 436 building release artifacts. The workflow now
caches Cargo 1.100 dependency build directories keyed by toolchain,
runner and workspace manifests including Cargo.lock. Local path checks
excluded all three workspace crates, incremental data and binaries.
Cache reuse and its effect on CI duration still require measurement.

The integration gates took 15m19s including the 10m25s release build.
Both descriptor checks, formatting, clippy and 444 Rust tests passed
with five ignored. Ten affected release suites took 3m38s and compared
112 paired cases, 4 Connect-Web calls and 5 Rust guards. The suites
include cancellation under a table lock, failed second copy, transaction
rollback, commit retries and recovery before and after commit.
See `benchmarks/results/m2-predicates-affected.json` and
`benchmarks/results/m2-predicates-timings.json` for inputs and timings.

### SQL Review V2 and rollout after corrected writes

The initial submitted issue had no approval. It stayed OPEN on Go
after the second review. The updated fixture sets approvalFindingDone
and the matching approvalInputVersion at each generation. An open
review thread still prevents the first rollout. The second run retires
that thread and creates one task under a manual stage policy.

The incremental check took three seconds, seven focused tests took
32 seconds and the debug build took 36 seconds. Using the same binary,
the updated differential passed 48 paired cases, four Web calls and
nine Rust guards in 24 seconds. The timing log includes the failed
fixture and the time to record its diagnostics.

The integration gates took 14m10s including the 10m23s release build.
Both descriptor checks, formatting, clippy and 445 Rust tests passed
with five ignored. Eleven affected release suites took 2m34s and compared
303 paired cases, 56 Connect-Web calls and 43 Rust guards. The suites
include approval, review, thread resolution, worker interruption, restart
and automatic rollout.
See `benchmarks/results/m2-review-dml-affected.json` and
`benchmarks/results/m2-review-dml-timings.json` for inputs and timings.

### SQLService.Query on PostgreSQL

Compared the pinned Go server at 746a8d401e9ecce10deec8e0069efe67660cef11
and Rust against disposable metadata and target databases. Twenty
Go reference requests informed the history and audit assertions.
The initial descriptor export required a direct struct.proto import.
An invalid Cargo filter invocation was corrected before running the
four focused tests. Incremental check took 42s, focused tests 150s
and the debug build 92s. The debug differential took 17s for 28 paired
cases, eight Connect-Web calls and three Rust guards. The same Query
suite took 12s on release.

The frozen integration passed both descriptor checks, formatting,
clippy and 447 Rust tests with five ignored. The release step took
13m42s including command overhead. The first plan_rules invocation
rejected release CLI arguments before testing. This fixture uses
its own licensed Go overlay and the workspace loopback test binary.

From descriptor verification through release the batch took 16m21s.
Eleven affected suites then took 5m09s wall time including diagnosis
and retry. They covered 474 paired cases, 124 Connect-Web calls and
12 Rust guards. The auth_info diagnostic still shows 54 of 60 matches
with the same six known differences in malformed requests and abrupt
connection closure. Other affected suites passed. Full CI for this
revision is pending. See `benchmarks/results/sql-query-cases.json`,
`m2-sql-query-timings.json` and `m2-sql-query-affected.json`.

### PostgreSQL schema export

Thirty requests against the pinned Go server established ordering
and SQL formatting. The paired debug run on isolated PostgreSQL
took 9s for 30 cases and eight Connect-Web calls. Incremental check
took 42s, two focused tests took 150s including compilation and the
debug build took 94s. Both the stored projection and the audit log
were checked after requests. The ZIP assertion verifies every entry,
CRC and decoded file, excluding compressor byte layout.

Clippy rejected an identity conversion on the response byte vector.
After removing it, the integration resumed at formatting with the
same verified descriptor inputs.

CI build job 151651077683 on 5a4a8f5 restored a 562036517-byte Rust
dependency cache in 8s. The build job took 10m53s compared with
11m24s in job 151633139039 on a60d3d4. This comparison spans two
different revisions and runners. The HA suite in the earlier run
took 15m18s to verify the real periodic tick and replica coordination.

The local integration took 21m58s from the first descriptor check
through the last affected suite, including the clippy correction.
Both descriptors, fmt, clippy and 449 workspace tests passed with
five ignored. Release compilation took 14m08s. Eleven affected
suites ran in 3m58s with 398 paired cases, 96 Connect-Web calls
and three Rust guards. Six known auth_info differences remained.
The schema export comparison passed 30 cases and eight browser calls
in 7s. See `benchmarks/results/schema-export-cases.json`,
`m2-schema-export-affected.json` and `m2-schema-export-timings.json`.
Full CI on this revision is pending.

### PostgreSQL table lifecycle

The incremental check took 3s, 12 focused tests took 26s and the
debug build took 32s. Twelve paired DDL scenarios passed on each of
PostgreSQL 16.16 and 18.7. After adding a contention barrier each
expanded comparison took 21s using the same debug server. An access
share lock delays the drop after the transaction renames a table and
primary key. Other connections still see the original tables and
stored dump during the wait. A duplicate table error rolls back both
changes and preserves the two journal rows. The interruption scenario
checks the target after commit, the pending changelog and the failed
attempt after replica expiry.

Both descriptor checks, formatting, clippy and 449 workspace tests
passed with five ignored. Integration gates took 12m18s through the
10m57s release build. Thirteen affected suites compared 190 cases,
32 Connect-Web calls and five Rust guards in 6m32s. This includes
retry, interruption, restart, backup, resync and SDL export.
See `benchmarks/results/task-ddl-cases.json`, `m2-table-lifecycle-affected.json`
and `m2-table-lifecycle-timings.json`. Full CI is pending.

### ReviewRun for later key additions

The first compile caught a key column borrowed from the local regex
captures. Borrowing the matching slice of the original SQL fixed the
lifetime. Incremental check took 2s, seven focused tests took 36s
and the debug build took 40s. The paired comparison took 28s for 53
cases, four Connect-Web calls and nine Rust guards using the pinned
Go server and isolated PostgreSQL metadata.

Both descriptors, fmt, clippy and 449 workspace tests passed with
five ignored. Local gates through release took 12m11s including
10m58s for the release build. Eleven affected suites passed 308 paired
cases, 56 Connect-Web calls and 43 Rust guards in 2m41s. The suites
cover the review worker, unsynchronized targets, restart, comments
and automatic rollout. See `benchmarks/results/review-findings-cases.json`,
`m2-review-added-keys-affected.json` and `m2-review-added-keys-timings.json`.
Full CI for this change remains pending.

### Primary key attachment on new PostgreSQL tables

The initial unnamed key path passed 13 focused tests and 14 paired
DDL scenarios per PostgreSQL version. After adding named keys the
incremental check took 2s, 20 focused tests took 27s and the debug
build took 30s. DDL passed 14 cases on PostgreSQL 16.16 in 24s
and the same cases on 18.7 in 22s. Review passed 55 cases, four
Connect-Web calls and nine Rust guards in 25s. The comparisons use
the pinned Go server with separate synthetic metadata and target
databases. They check actual rows, logs, audit, schema history,
constraint names and task state across interruption.

Both descriptors, formatting, clippy and 450 workspace tests passed
with five ignored. The integration took 12m30s through the 10m54s
release build. Seventeen affected suites passed 298 paired cases,
44 Connect-Web calls and 48 Rust guards in 8m12s. See
`benchmarks/results/m2-execute-added-keys-affected.json`,
`m2-execute-added-keys-timings.json`, `task-ddl-cases.json` and
`review-findings-cases.json`. Full CI for this change is pending.

### SQL Editor reader selection

The free server pair and licensed test fixtures use separate disposable
PostgreSQL targets. Invalid credentials on admin and on an unselected
reader verify that successful requests use the intended endpoint.
Check manual and automatic selection, ambiguity, missing source IDs,
permission failures, audit row omission and query history.

The first comparison exposed missing Enterprise masking reasons for
constant columns. The pinned query component returns an empty reason
for each literal. After matching the response and audit, incremental
check took 9s, four focused tests took 45s and the debug build took
46s. Debug comparison passed 45 paired cases, eight browser calls and
three Rust guards in 59s. Licensed cases use the existing synthetic
public key overlay and workspace loopback test executable.

The frozen run passed descriptor checks, formatting, clippy and
451 Rust tests with five ignored. Gates through release took 12m16s
including 10m53s for release. Nine affected suites took 4m40s for
383 paired cases, 96 browser calls and three Rust guards. Six known
auth_info diagnostic differences remain. Query passed in 54s with
the licensed fixture and release binaries. See
`benchmarks/results/sql-query-cases.json`, `m2-reader-routing-affected.json`
and `m2-reader-routing-timings.json`. Full CI remains pending.

### PostgreSQL EXPLAIN for literal projections

Observed ten requests against the pinned Go server, including an
invalid format and a multi-statement batch. The incremental check
took 9s, four focused tests took 47s and the debug build took 48s.
The debug comparison took 61s for 57 paired cases, 12 Connect-Web
calls and three Rust guards. Compare the PostgreSQL plan text and
structured result metadata, query history and row-free audit data.

Descriptor checks, fmt, clippy and workspace tests passed with 451
tests and five ignored. The integration gates through release took
12m14s including 10m57s to build. The nine affected suites took
4m41s for 395 paired cases and 100 Connect-Web calls. Six known
auth_info diagnostic differences remain. SQL Query passed in 54s
with 57 paired cases, 12 Web calls and three Rust guards. Licensed
cases use the test server and synthetic Go key overlay. See
`benchmarks/results/m2-explain-timings.json`, `m2-explain-affected.json`
and `sql-query-cases.json`. Full CI on the published SHA is pending.

### SQL Editor row limits and admin policy

Incremental check took 10s and seven focused tests passed in 46s.
Reused the loopback executable from those tests for debug comparisons,
saving a separate debug CLI build. In 68s the pinned Go and Rust
servers matched on 90 requests and 16 Connect-Web calls. Three Rust
guards passed. On restart, the Team fixture capped a 12-row result at
four via its project policy. The Enterprise fixture capped it at nine
via its workspace policy. Two simultaneous requests returned one and
four rows or one and nine, respectively. The explicit admin request
was denied or allowed according to the workspace flag. Both servers
kept the original SQL in history and omitted rows from audit.

The frozen integration passed both descriptor checks, formatting,
clippy and 453 Rust tests with five ignored. Gates through release took
12m54s, including 1m47s for workspace tests and 10m43s for release.
Eight affected suites took 1m48s for 437 paired cases, 96 Connect-Web
calls and three SQL guards. The same six auth_info differences remain.
The SQL verifier took 35s with the shared synthetic license fixture.
The loopback executable handled licensed requests, and the release
CLI handled the Free requests. See `m2-query-policy-timings.json`,
`m2-query-policy-affected.json` and `sql-query-cases.json` in
`benchmarks/results`.

The interval from descriptor checks through affected verification
fell from 16m56s to 14m43s. This comparison covers different suites.
The query policy change touched policy reads and the projection
recognizer, so the local set includes org_read and review_run.
The full CI matrix still covers database and instance synchronization.
Reusing the debug test server moved compilation into workspace tests.
No independent compiler speedup has been established.

### SQL Editor downloads

Captured 20 reference calls against the pinned Go server. Incremental
check took 42s and eight focused tests passed in 2m32s after regenerating
the wire types. Debug comparisons took 71s for 114 paired requests,
20 Connect-Web calls and seven Rust guards across Query and Export.
The fixtures cover CSV and JSON escaping, duplicate aliases, empty and
multi-statement results, 64-bit integers, REST, explicit and automatic
data sources and licensed row caps. The guard cases include rejection
of passwords, admin mode, remote delivery and a mixed read/write batch.

Both descriptor checks, fmt, clippy and workspace tests passed with
454 Rust tests and five ignored. The frozen gates through release took
18m19s including 14m06s for release. The regenerated descriptor required
recompiling bytebase-wire. Eleven affected suites took 2m29s for 624
cases and 148 Connect-Web calls with the six known auth_info differences.
Query and Export took 37s for 114 paired requests, 20 browser calls
and seven Rust guards. Free cases use the release CLI. Licensed cases
use the test server and synthetic Go overlay. See the reports in
`benchmarks/results/m2-sql-export-affected.json`,
`m2-sql-export-timings.json` and `sql-query-cases.json`.

### PostgreSQL text changes and recovery

Incremental check took 3s, 28 focused tests passed in 39s and the debug
server built in 44s. The expanded review fixture exceeded a single
100-comment page at attempt 52. The verifier now follows tokens and
checks each page length, unique comment IDs and the complete sequence
against stored rows. Reused the binaries for the failed review suite and
the remaining recovery suite. Five successful debug comparisons took
108s for 142 paired cases, eight Connect-Web calls and nine Rust guards.

The archive contained just the row selected by the escaped pattern.
Applying rollback restored its note and preserved a later balance edit.
The autocommit interruption left one suffix on the row and two trigger
events across both committed phases. The two blocked writers were reaped
after restart without applying their changes.

The frozen revision passed both descriptor checks, formatting, Clippy
with warnings denied and 456 workspace tests with five ignored. Release
compilation took 660s. Fifteen release suites reused one binary and took
332s for 271 paired cases, 28 Connect-Web calls and 48 Rust guards. Wall
time from descriptor verification through the last suite was 17m47s.
See `benchmarks/results/m2-text-patterns-{affected,timings}.json`.
Full regression for this change is pending CI.

The preceding query policy change `724560f` passed all seven jobs of
[run 49328493494](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49328493494)
in 25m50s. The probes job warned about an unmatched artifact glob.

### Request and approve PostgreSQL access grants

Verified against pinned Go and isolated PostgreSQL with a synthetic
Enterprise entitlement. The stored caller, query digest, search vector,
approval finding and audits matched. An injected issue insert failure
left one pending grant without a backlink. With the project locked, two
requests committed pending rows and waited, then acquired distinct
issue numbers and reciprocal links. A denied self-vote left the grant
pending. An administrator vote activated its TTL.

Incremental check took 40s, five focused Rust tests took 161s including
wire regeneration, and debug differential took 27s. Both debug and
release ran 91 grant cases, 24 Connect-Web calls and two Rust guards
that rejected a write query and an unsupported approval condition
before creating any grant or issue.

Frozen integration took 20m51s. Both descriptor checks, formatting,
Clippy and workspace tests passed with 457 tests and five ignored.
Release compilation took 855s. Ten suites took 147s for 523 cases, 116
Connect-Web calls and nine Rust guards. The count includes the existing
six reviewed authentication diagnostic differences among 60 auth-info
cases. See `benchmarks/results/m2-grant-create-{affected,timings}.json`.
CI now uploads the authentication diagnostics from the job that creates
them and fails if the artifact is missing. Full CI is pending.

SQL export at `a0abe04` passed all seven jobs of
[run 49334316961](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49334316961)
in 27m44s. PostgreSQL text changes at `e5ae90f` are next in CI.

### PostgreSQL metadata and changelog previews

The initial focused run caught a regex that could match non-UTF-8 bytes.
Restricted the SDL column list to accepted ASCII tokens. Go returned
401 for an unauthenticated request where the Rust HTTP router still
returned 405. Registered both RPC paths and repeated the affected tests.
The final incremental check took 8s and six Rust tests passed in 27s.
The debug comparison took 10s for 69 cases, 12 Connect-Web calls and
two Rust guards. Twelve paired previews executed against a disposable
PostgreSQL database with column checks and a rollback after each.
The API left metadata, history, changelogs and diff audit counts intact.

PostgreSQL text changes at `e5ae90f` passed seven jobs in 24m33s on
[run 49340600006](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49340600006).

The frozen schema revision passed both descriptor checks, fmt, Clippy
and 459 Rust tests with five ignored. Cargo reported 14m13s for release.
A shell check assumed that a lazily created fixture already existed.
After correcting that check, the same release binary ran all eleven
affected suites in 252s. The 525 cases include six previously reviewed
auth-info diagnostic differences. There were 108 Connect-Web calls and
nine Rust guards. Wall time from descriptor checks to logout was
22m48s, including the interruption. See
`benchmarks/results/m2-database-diff-{affected,timings}.json`. Full CI
on this revision is pending.

### SQL and XLSX downloads

The incremental check took 3s and seven focused tests took 42s. The
debug comparison took 76s for 136 paired cases, 28 Connect-Web calls
and seven Rust guards. Executed SQL downloads against temporary tables,
including quoted identifiers, doubled apostrophes, a large integer,
NULL and Unicode. Checked workbook contents by cell address and text
through column AD. Formula-like text remained literal. The comparison
covers workbook data and structure, with no desktop spreadsheet GUI test.

Grant creation at `cd24303` passed all seven jobs of
[run 49346031586](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49346031586)
in 25m44s.

Both descriptor checks, formatting, Clippy and 460 workspace tests
passed with five ignored. Frozen integration took 15m35s, including
11m04s for one release build and 155s for eleven affected suites. The
646 cases include six known auth-info diagnostics. There were 156
Connect-Web calls and seven Rust guards. See
`benchmarks/results/m2-export-formats-{affected,timings}.json`. CI is
pending for this change.

### PostgreSQL integer column changes

The incremental check took 2s, 29 focused tests took 33s and the debug
build took 31s. The paired DDL verifier took 28s for 15 cases. It ran a
DiffMetadata preview through BatchRunTasks, inserted a value above the
signed 32-bit range and compared catalog, schema history and metadata.
The fixture also checks rollback, lock contention and recovery after the
managed commit. Coverage is limited to the integer targets in the DDL
parser.

Database diff at `1db84e1` passed all seven jobs of
[run 49351618647](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49351618647)
in 24m51s.

Both descriptor checks, formatting, Clippy and 461 workspace tests
passed with five ignored. Frozen integration took 18m19s, including
11m05s wall time for the release build and 6m01s for 12 affected suites.
The release checks covered 235 paired cases, 32 Connect-Web calls and
14 Rust guards. See `benchmarks/results/m2-column-types-{affected,timings}.json`.
Full CI on this revision is pending.

### Managed PostgreSQL database creation

The incremental check took 3s, 30 focused tests took 36s and the debug
build took 36s. The paired debug suite took 33s for 44 cases, four
Connect-Web calls and three additional Rust guards. The Web calls cover
rollout creation. The worker comparison uses HTTP requests and checks
the database owner, audit entries, task result, schema, dump and history.
The fixture rejects a missing grant and conflicting project reservations,
including a soft-deleted row. A failing metadata trigger rolls the
reservation back. Cancellation during the ownership lock leaves no
managed database. Killing each process after DDL and before schema
projection leaves the database intact. Restart marks the abandoned run
failed after the fixture ages its replica heartbeat.

SQL and XLSX downloads at `a9ad516` passed all seven jobs of
[run 49356979701](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49356979701)
in 26m05s.

Both descriptor checks, formatting, Clippy and 462 workspace tests
passed with five ignored. Frozen integration took about 19 minutes,
including 11m08s for the release build and 6m50s for 15 affected suites.
The release checks covered 309 paired cases, 40 Connect-Web calls and
17 Rust guards. See `benchmarks/results/m2-create-worker-{affected,timings}.json`.
Full CI on this revision is pending.

### PostgreSQL literal defaults

The incremental check took 3s, 32 focused tests took 43s and the debug
build took 50s. All 15 paired debug DDL cases passed in 30s. Inserts
omitting columns returned the expected default values. The tests also
compared existing rows, a quoted text literal containing a semicolon,
the dump and catalog after rollback and contention, and a populated
column after interruption between DDL commit and changelog completion.

Both descriptor checks, formatting, Clippy and 464 workspace tests
passed with five ignored. Frozen integration took 19m51s with 11m12s
for the release build and 7m26s for 15 affected suites. These covered
295 paired cases, 36 Connect-Web calls and 17 Rust guards. See
`benchmarks/results/m2-column-defaults-{affected,timings}.json`.
Full CI on this revision is pending.

Integer type changes at `7e918ea` passed all seven jobs of
[run 49362474460](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49362474460)
in 25m58s.

### Fresh metadata and 3.25 upgrades

An injected history write failure exposed a missing version in the
Rust startup diagnostic. The revised error includes version and SQLSTATE.
The debug retry selected the DDL verifier, which passed 15 cases. The
release startup verifier then confirmed SQLSTATE P0001, rollback of the
column addition and resumption without duplicating the export permission.
Go and Rust schema-only dumps matched after fresh setup and after upgrade.
The only omitted dump lines were random psql restriction keys. A first
signup produced a workspace administrator who could log in after restart.
A third database held both processes on lock 1002, then admitted both
with a single version and secret row. Rust also rejected an unrelated
public relation and a future version.

Both descriptor checks, formatting, Clippy and 465 workspace tests passed
with five ignored. Frozen integration took 5m55s. The release build took
44s and 12 affected suites took 4m59s. Their 505 cases include six known
auth-info diagnostic differences, with 136 Connect-Web calls and 16 Rust
guards. See `benchmarks/results/m2-metadata-startup-{affected,timings}.json`.
Full CI is pending.

### Historical upgrades from 3.21.0

The focused test caught two incorrect 3.24 version labels before SQL
execution. The revised test checks every version and resumption offset.
The debug comparison took 17s. A concurrent writer made plan 1 ineligible
and inserted a later plan. Both servers committed 99 drafts and rolled
the second batch back when the fixture rejected plan 102. Restart
preserved those rows and created the remaining drafts. The completed
databases matched on all 104 draft rows, history, schema-only dump,
saved query folder, star, bindings and the migrated settings. See
`benchmarks/results/metadata-startup-cases.json`.

Both descriptor checks, formatting, Clippy and 465 workspace tests
passed with five ignored. Frozen integration took 7m03s, including
46s for the release build and 6m04s for 15 affected suites. Their 753
cases include six known auth-info diagnostic differences. They covered
220 Connect-Web calls and 18 Rust guards. See
`benchmarks/results/m2-metadata-upgrades-{affected,timings}.json`.
Full CI for the combined metadata change is pending.

### Audit backfill and 123 metadata steps

The 25s debug comparison included a 3.13.20 database with 10,006
synthetic audit events. Both servers retained the committed first
10,000 rows after a trigger rejected the second batch. Restart yielded
10,002 email conversions and preserved an unknown ID, a non-numeric
ID, an existing email and a service account reference. All sequence
markers survived. Schema dumps and recorded version sequences matched.

Both descriptor checks, formatting, Clippy and 466 workspace tests
passed with five ignored. Frozen integration took 7m44s, including
46s for the release build and 6m45s for 17 affected suites. Their 862
cases include six known auth-info diagnostic differences. They covered
252 Connect-Web calls and 18 Rust guards. See
`benchmarks/results/m2-metadata-audit-{affected,timings}.json`.
Full CI for the combined metadata upgrade is pending.

### Legacy metadata upgrade and startup pilot

The debug verifier took 28s across six scenarios plus two Rust guards.
The Go oracle failed at 3.15.6 without an active human principal.
Both servers rolled the creator column change back. After a synthetic
end user was added, they reached 3.25.3 with the same full history,
schema dump, global secret and workspace identifier.

Database creation at `3e95a8e` passed all seven jobs of
[run 49367939977](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49367939977)
in 26m48s.

Both descriptor checks, formatting, Clippy and 466 workspace tests
passed with five ignored. Frozen integration took 3m50s including a 46s
release build. Nine affected suites covered 378 pairs, 104 Connect-Web
calls and four Rust guards. Full CI is pending for this combined group.

Run `orca-build python3 benchmarks/measure_metadata_startup.py --source ../bytebase-source --go-binary "$GO_BINARY" --binary "$CARGO_TARGET_DIR/release/bytebase-rust"`.
The Linux pilot took 46s on PostgreSQL 16.16 with one warmup pair and
five measured pairs in alternating order, one process at a time. Each
pair used independent databases. All schema-only hashes matched.
The table reports medians and (Go minus Rust) / Go. See
`benchmarks/results/metadata-startup-pilot.json` for raw samples,
minima, maxima, CPU ticks, binary hashes and machine details.

| Phase | Metric | Go | Rust | Reduction |
|---|---|---:|---:|---:|
| Fresh | Ready ms | 1429.27 | 344.32 | 75.91% |
| Fresh | Idle PSS KiB | 340613 | 21802 | 93.60% |
| Fresh | Peak RSS KiB | 342260 | 23840 | 93.03% |
| Restart | Ready ms | 1115.345 | 24.441 | 97.81% |
| Restart | Idle PSS KiB | 341059 | 21991 | 93.55% |
| Restart | Peak RSS KiB | 342720 | 24060 | 92.98% |

The Rust server implements fewer features. These are startup results for
the compared binaries with warm filesystem caches. The readiness poll
interval was 5ms and the idle reading was taken one second after the
health check. Process memory excludes PostgreSQL. Shared cgroup readings
include other processes. This pilot cannot establish steady-state memory
or throughput improvements under a full application workload.

### 2026-12-15 Connect authentication discovery errors

On base 8740a91, the two descriptor checks, fmt, strict Clippy, workspace
tests (467 passed, 5 ignored) and release binaries including examples passed.
Clippy first flagged an identity String conversion. After removal, fmt and
Clippy passed and the release comparison used the corrected code.
Pre-fix debug comparison took 22 s. From the first descriptor check
through the last affected verifier took 908 s including the lint correction.
One release build took 664 s. Eight affected comparisons took
109 s with the same release binary and pinned Go server.

The suites covered auth discovery, login, logout, signup, actuator, OAuth
login, workspace switching and exchange (438 paired cases, 144 web calls).
Discovery matched 65/66, with all 16 Connect-Web calls passing. The previously
divergent five malformed request diagnostics matched. Added multiline,
unknown-field, array, object and two gzip error checks. The OIDC fixture
with an abrupt TLS shutdown still differs. See auth-info-cases.json,
auth-info-summary.json and m2-auth-diagnostics-* in benchmarks/results.
Full CI for this revision remains pending.

### 2026-12-15 PostgreSQL defaults CI and metadata publication

[Run 49373628955](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49373628955)
passed all seven jobs on 6fc72969fa905a88d814fd61f24bf1fd485a08ef in
27 min 16 s. The build took 10 min 49 s and the real HA check ran alongside
the other differential jobs. The four subsequent metadata commits were
published together through 8740a913052f01eaa3a151ccc20523cd5ab9da61.
[Run 49379239099](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49379239099)
was pending at the start of the constraint review integration.

### 2026-12-15 SQL Review V2 constraint drops

Base 7b93e18 passed both descriptor checks, fmt, Clippy with warnings denied
and 471 workspace tests with 5 ignored after adding constraint review.
Incremental check took 3 s, 12 focused tests took 39 s and the debug
comparison took 44 s. The integration took 893 s including 665 s for
one release build and 154 s for eight affected suites. The pinned Go app
and Rust release completed 227 paired cases, 40 Connect-Web calls and 52
Rust guards across reviews and automatic rollout. Full CI remains pending.

The findings suite covers 77 paired cases including two interrupted
completion transactions. Both servers abandoned the old attempt and posted
one finding on retry for each scenario. See m2-review-constraint-* and
review-findings-cases.json under benchmarks/results. For issue 302,
resolve each ordered array of *_row_ids against history using the field
name without that suffix. The verifier compares complete responses and
persisted state before interning rows, then checks reconstruction. The old
58 cases round-tripped from 4,704,579 to 179,135 bytes in a local trial.
The extended 77-case result occupies 230,327 bytes.

### 2026-12-15 Metadata upgrade CI

[Run 49379239099](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49379239099)
passed all seven jobs on 8740a913052f01eaa3a151ccc20523cd5ab9da61
in 26 min 08 s. The build took 9 min 20 s. Published the auth and
review commits together on ec191674ada421db214319dc08c7ae6df62f7d7b,
tracked by [run 49384825521](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49384825521).

### 2026-12-15 PostgreSQL Task Executor constraint lifecycle

On ec19167, incremental check took 3 s and 36 focused tests took
31 s. Debug comparison took 32 s. Both descriptor checks,
fmt, Clippy with warnings denied and workspace tests passed (471 passed,
5 ignored). The integration took 1189 s, including 664 s for one release
build and 451 s for 15 affected suites. The release and pinned Go app
covered 298 paired cases, 36 web calls and 17 Rust guards. See
benchmarks/results/m2-task-constraint-* and task-ddl-cases.json.

The 18 DDL cases include named inline and composite primary keys, a failed
transaction restoring a dropped key, duplicate rows after a committed drop,
rollback after a missing constraint and restart after committing DDL but
before finalizing the changelog. Compared the catalog, SQL dump, metadata,
audit and task history. Full CI for this revision is pending.

### 2026-12-15 Primary key loss and constraint review

On f06e066 the focused Rust selection passed 12 tests. The debug comparison
ran for 44 seconds. The integration from descriptors through affected tests
took 896 seconds. Both descriptor checks, fmt, strict Clippy, workspace tests
(471 passed, 5 ignored) and one release build (664 seconds) passed.
Eight affected suites took 157 seconds on the same release and pinned Go
binaries, covering 241 paired cases, 40 browser calls and 52 Rust guards.

The 91-case findings comparison includes 14 additional attempts. It checks
simultaneous P1 threads, preserving one after a rule change, reversing
target order, independent MySQL key replacement on two tables, the
PostgreSQL primary versus unique distinction and the existing crash cases.
See review-findings-cases.json and m2-review-key-loss-* in benchmarks/results.
Full CI pending.

### 2026-12-15 Authentication and constraint review CI

[Run 49384825521](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49384825521)
passed all seven jobs on ec191674ada421db214319dc08c7ae6df62f7d7b
in 28 min 01 s. The discovery suite retains its documented TLS difference.
The executor and primary key review group was published together through
8d9a23d4517c4ce86b0709e4d0ab5b0c8f8f0418 in
[run 49390520031](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49390520031).

### 2026-12-15 PostgreSQL editor unions and downloads

On 8d9a23d, 8 focused Rust tests and 150 loopback comparisons passed.
The debug comparison took 78 s. Both descriptor checks, fmt, strict Clippy
and workspace tests passed (472 passed, 5 ignored). A single release build
took 666 s. Eleven affected suites ran for 160 s on that release, with
666 paired cases, 160 Connect-Web calls and 10 Rust guards. The authentication
discovery suite retains the documented abrupt TLS close discrepancy.

The SQL suite took 43 s on release with the same licensed fixture cache as
debug. It compared 150 cases including REST, four download formats, history,
audit row omission, null handling, decimals, quoted delimiters and row limits.
Its 32 web calls cover binary and JSON, including 9007199254740993. Timing
includes test setup and does not measure backend throughput. See
benchmarks/results/sql-query-cases.json and m2-query-sets-*. Full CI pending.

### 2026-12-15 Runner shutdown and interrupted reviews

[Run 49390520031](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49390520031) passed all seven jobs on
8d9a23d4517c4ce86b0709e4d0ab5b0c8f8f0418 in 25 min 44 s.

On base ed8f56d the focused Rust run took 46 s for 41 tests. The debug
comparison took 72 s. Both descriptor checks, fmt, strict Clippy and
workspace tests passed (472 passed, 5 ignored). Release took 666 s.
The same release served 11 suites in 495 s, with 261 paired cases,
28 Connect-Web calls and 81 Rust checks. Full CI pending for this change.

The restart suite covers four crashes and two graceful stops with blocked
review completion. Both servers exited successfully on SIGINT and SIGTERM.
Their replica rows disappeared before restart without adjusting heartbeat
timestamps. The sibling completed, the interrupted transaction left no
partial findings and the review could be retried. A Rust fixture trigger
also checks the blocked waiter has gone before lease deletion. This test
does not establish that every managed database session has drained.
See benchmarks/results/review-restart-cases.json and m2-runner-shutdown-*.

### 2026-12-15 PostgreSQL task cancellation at shutdown

[CI 49395844884](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49395844884) passed all seven jobs on
ed8f56de87462b5044edb2ceb30bb2e02b70e1eb in 27 min 52 s.

On base 3a59222, incremental check took 4 s and 41 focused tests
took 8 s. The debug build took 18 s and its comparison took
58 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (472 passed, 5 ignored). One release build took 666 s.
The 13 affected suites took 402 s on that release, with 171 paired
cases, 8 Connect-Web calls and 57 Rust checks. Full CI pending.

The recovery suite interrupts two transactions after each has updated
one row and blocked on another. A sequence proves both first writes ran.
With plain TCP and with verified client and server certificates, the Rust
drivers released both sessions before the heartbeat DELETE completed.
Go and Rust exited successfully and removed their leases. Restart without
aging the lease classified both runs as abandoned. Neither partial writes
nor extra trigger rows survived. The four crash scenarios remain covered
in benchmarks/results/task-pg-recovery-cases.json. Unreachable targets and
cancellation racing a commit remain outside the graceful shutdown cases.
See benchmarks/results/m2-task-drain-* for timing and suite totals.

### 2026-12-15 PostgreSQL named primary key replacements

[CI 49401461737](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49401461737) passed all seven jobs on
3a59222e379c620dbddd9e4076267a741378b4f9 in 25 min 52 s.

On base bf47302, incremental check took 3 s and 43 focused tests
took 38 s. The debug build took 44 s and its comparison took
77 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (474 passed, 5 ignored). One release build took 669 s.
The 18 affected suites took 577 s on that release, with 373 paired
cases, 48 Connect-Web calls and 79 Rust checks. Full CI pending.

Seventeen new review cases cover named inline and composite keys on
public tables, a key dropped later in its creating sheet, replacement,
explicit RESTRICT, separate rule switches and reordered targets. The Go and
Rust servers produced the same finding history. The executor suite checked
a duplicate row rollback, a successful composite replacement and a crash
after target commit. The projection and pg_constraint retained the new key
on restart. The fixtures exercise review and execution separately. Evidence
is in review-findings-cases.json and task-ddl-cases.json.
See benchmarks/results/m2-review-create-* for timing and suite totals.

### 2026-12-15 Encrypted SQL Editor downloads

[CI 49406997734](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49406997734) on bf473020c43d826db8f5369f337e2f4168872395 was pending at local freeze.

On base 614b334, incremental check took 26 s and 9 focused tests
took 111 s. The loopback comparison took
82 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (475 passed, 5 ignored). One release build took 725 s.
The 11 affected suites took 165 s on that release, with 676 paired
cases, 164 Connect-Web calls and 10 Rust checks. Full CI pending.

The 160 SQL cases include eight protected downloads, each opened by
the pinned Go reader. Compare statement and result files for CSV, JSON,
SQL and XLSX, including REST batches, Unicode passwords, row limits and
an empty result path in the plain export cases. Check AE-2 headers, distinct
salts, incorrect passwords and tampered authentication codes. Both servers
omit the password and response content from audit. Two additional protected
requests exercise an inaccessible database and a missing database. The 36
Connect-Web calls include binary and JSON protected downloads.
The independent authentication discovery suite retains the documented
abrupt TLS close difference. See benchmarks/results/sql-query-cases.json.
See benchmarks/results/m2-download-aes-* for timing and suite totals.

### 2026-12-15 SQL Editor JIT permissions

[CI 49406997734](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49406997734) passed all seven jobs on
bf473020c43d826db8f5369f337e2f4168872395 in 27 min 30 s.

[CI 49412162745](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49412162745) passed all seven jobs on
614b334ec7d511c6c32f40d93beedc17ca2bf26f in 26 min 27 s.

On base d089f89, incremental check took 11 s and 10 focused tests
took 56 s. The loopback comparison took
92 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (475 passed, 5 ignored). One release build took 675 s.
The 12 affected suites took 187 s on that release, with 803 paired
cases, 196 Connect-Web calls and 12 Rust checks. Full CI pending.

The 196 paired SQL cases and 44 Connect-Web calls include grant selection,
licensed restart, immediate revocation, inactive states, schema and target
isolation, encrypted downloads and separate EXPLAIN authorization. A viewer
with database access can read matching literals and export only with the
appropriate scope. Both servers return HTTP 200 with a result error on a
denied query and HTTP 403 on a denied export. Both record failed history
and a warning audit. See benchmarks/results/sql-query-cases.json.
The separate discovery suite retains one known abrupt TLS close difference.
See benchmarks/results/m2-editor-jit-* for timing and suite totals.

### 2026-12-15 PostgreSQL compound review conditions

[CI 49416929250](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49416929250) on d089f89a59ad0e3ea57f3f4922f9f3586cd21ac5 was pending at local freeze.

JIT CI has not started at local freeze.

On base 429bd36, incremental check took 2 s and 15 focused tests
took 38 s. The debug build took 43 s and the comparison took
60 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (477 passed, 5 ignored). One release build took 668 s.
The 11 affected suites took 240 s on that release, with 319 paired
cases, 52 Connect-Web calls and 72 Rust checks. Full CI pending.

The 119 review comparisons include multiple NU101 findings on a single
statement, independent offsets for identical comparisons, a Unicode prefix,
grouping across three statements, reordering, replay and supersession.
Both servers retain findings across retries and recover when the process
dies during completion. The suite also checks open threads blocking rollout
and the corrected sheet becoming eligible for task creation. Plan check
cancellation covers local and remote interruption and stale generations.
See benchmarks/results/review-findings-cases.json.
See benchmarks/results/m2-review-predicates-* for timing and suite totals.

### 2026-12-15 PostgreSQL standalone indexes

[CI 49416929250](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49416929250) passed all seven jobs on
d089f89a59ad0e3ea57f3f4922f9f3586cd21ac5 in 27 min 38 s.

[CI 49421752825](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49421752825) on 429bd369f02a463a126ef1a93f9b79ea92dd143e was pending at local freeze.

ReviewRun CI had not started at local freeze.

On base 8870749, incremental check took 10 s and 20 focused tests
took 54 s. The debug build took 60 s and the comparison took
171 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (478 passed, 5 ignored). One release build took 671 s.
The 18 affected suites took 592 s on that release, with 456 paired
cases, 44 Connect-Web calls and 77 Rust checks. Full CI pending.

Compare primary and standalone index ordering, unique flags, descending
columns, NULL ordering, operator classes and restore SQL after catalog
changes. A rollback preserves a previously dropped index. The cancellation
fixture checks a granted lock from CREATE INDEX before cancelling the
blocked update in the same transaction. Recovery checks an index committed
on the target before the metadata worker stopped. See database-sync,
task-ddl and task-pg-concurrent cases under benchmarks/results.
See benchmarks/results/m2-postgres-index-* for timing and suite totals.

### 2026-12-15 Deferred PostgreSQL constraints

[CI 49426240153](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49426240153) on 8870749d8490be5c69d077e75fb643963a2e16cd was pending at local freeze.

[CI 49421752825](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49421752825) passed all seven jobs on
429bd369f02a463a126ef1a93f9b79ea92dd143e in 27 min 10 s.

Index CI had not started at local freeze.

On base 0b3c184, incremental check took 2 s and 21 focused tests
took 22 s. The debug build took 30 s and the comparison took
52 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (479 passed, 5 ignored). One release build took 674 s.
The 18 affected suites took 590 s on that release, with 459 paired
cases, 44 Connect-Web calls and 78 Rust checks. Full CI pending.

The first catalog comparison found HTTP 501 instead of 200 after 12 s.
An isolated PostgreSQL probe showed the deferred key recheck trigger and
the stale relation flag after DROP. The revised reader checks live triggers,
preserves a user trigger rejection and retains the previous stored schema.
The gate timings cover the corrected revision. Its catalog-only development
check took 22 s for 22 cases and eight Web calls. The prior full debug run
took 113 s. The full release database sync check took 110 s with
replica cache, interruption and restart coverage. Twenty DDL comparisons
cover a deferred duplicate rejected at commit, a duplicate corrected within
the transaction, history and post-commit recovery. See database-sync and
task-ddl cases under benchmarks/results.
See benchmarks/results/m2-unique-keys-* for timing and suite totals.

### 2026-12-15 Schema exports with PostgreSQL indexes

[CI 49426240153](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49426240153) passed all seven jobs on
8870749d8490be5c69d077e75fb643963a2e16cd in 25 min 50 s.

[CI 49430428918](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49430428918) on 0b3c184a25b7c559bce6ebca5d8147cc0a2a3c6a was pending at local freeze.

Deferred key CI had not started at local freeze.

On base 21be9f6, incremental check took 2 s and 5 focused tests
took 40 s. The debug build took 40 s and the comparison took
25 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (481 passed, 5 ignored). One release build took 668 s.
The 8 affected suites took 314 s on that release, with 312 paired
cases, 40 Connect-Web calls and 23 Rust checks. Full CI pending.

The first debug assertion inspected Python's escaped representation of a
response containing a quoted text default. Compare the actual decoded SQL
instead. The same debug binary then passed 30 export and 26 catalog cases.
Release checks include full database sync and compare the SQL and single
and multi-file SDL of the synchronized table, preserving the database
metadata and audit state. See schema-export and database-sync cases.
See benchmarks/results/m2-index-export-* for timing and suite totals.

### 2026-12-15 PostgreSQL schema editor drafts and column defaults

[CI 49430428918](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49430428918) passed all seven jobs on
0b3c184a25b7c559bce6ebca5d8147cc0a2a3c6a in 25 min 27 s.

[CI 49434502233](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49434502233) on 21be9f65c00257f59b900a3675cba4e5ee9620f5 was pending at local freeze.

Index export CI had not started at local freeze.

On base 86deb17, incremental check took 3 s and 25 focused tests
took 36 s. The debug build took 41 s and the comparison took
47 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (482 passed, 5 ignored). One release build took 678 s.
The 14 affected suites took 420 s on that release, with 322 paired
cases, 52 Connect-Web calls and 11 Rust checks. Full CI pending.

The first task differential exposed a statement ordering mismatch. The
pinned Omni diff sorts column changes by name and fills addition slots in
target order. Apply that ordering before emitting SQL.

Compare concurrent drafts, explicit stored objects, project scope and denial
on both real servers. Check 16 metadata and 12 schema Connect-Web calls in
JSON and binary. Apply generated SQL in disposable transactions, inspect
column_default, then roll back and check table absence. Separately submit
the exact widening and default additions to the migration scheduler. Check
the preexisting row, history, live schema, audit and a wider insert.
See benchmarks/results/m2-editor-preview-* for timing and suite totals.

### 2026-12-15 Review synchronized primary key replacements

[CI 49434502233](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49434502233) passed all seven jobs on
21be9f65c00257f59b900a3675cba4e5ee9620f5 in 28 min 3 s.

[CI 49438805728](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49438805728) on 86deb17b65743456224429661834a9056f31f4f8 was pending at local freeze.

Schema editor CI had not started at local freeze.

On base a48a0ab, incremental check took 2 s and 16 focused tests
took 39 s. The debug build took 36 s and the comparison took
75 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (483 passed, 5 ignored). One release build took 671 s.
The 11 affected suites took 250 s on that release, with 328 paired
cases, 52 Connect-Web calls and 72 Rust checks. Full CI pending.

The debug timings precede a strict Clippy correction for a nested
condition in replacement name validation. The original name already
passed the keyword check on DROP. Workspace and release checks cover
the revised condition. The review comparison covers a stored PostgreSQL primary key on two
targets, explicitly named and anonymous replacements, reversed targets,
name reuse and policy changes. Compare the retained DC101 and retired
PK102 threads through ListIssueComments, audit and persisted state.
Interrupt completion and retry the replacement sheet after recovery.
See benchmarks/results/review-findings-cases.json.
See benchmarks/results/m2-review-replacement-* for timing and suite totals.

### 2026-12-15 PostgreSQL column catalog batching

[CI 49438805728](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49438805728) passed all seven jobs on
86deb17b65743456224429661834a9056f31f4f8 in 25 min 36 s.

[CI 49442620703](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49442620703) on a48a0ab7e8d39df749a4ea593253e5fcfc96f2b7 was pending at local freeze.

Review replacement CI had not started at local freeze.

On base f586a8a, incremental check took 9 s and 1 focused tests
took 50 s. The debug build took 57 s and the comparison took
22 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (483 passed, 5 ignored). One release build took 677 s.
The 17 affected suites took 463 s on that release, with 412 paired
cases, 60 Connect-Web calls and 15 Rust checks. Full CI pending.

One SyncDatabase request for 17 synthetic tables issued 17 column queries
on f586a8a and three on the candidate. The baseline release SHA256 was
284fa72c0517e33524bb29f14765699e54eb8cf17ef02693c5baf7d76c9d7ff4.
For the baseline, run the database_sync catalog-only fixture against that
release with the expected count set to 17. The initial log count was zero
because PostgreSQL redirected stderr. Use the fixture's direct stderr log
on the disposable target. The baseline assertion passed before the count
was attached to the saved case. See database-sync-cases.json for the new
count and paired catalog. These counts measure statements only. Runtime
memory and latency still need independent benchmarks.

The fixture checks defaults and keys across reversed creation order,
rejects a 129-column final table without replacing the previous snapshot,
and restores the original one-table state before testing contention.
See benchmarks/results/m2-catalog-batches-* for timing and suite totals.

### 2026-12-15 PostgreSQL table and column comments

[CI 49442620703](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49442620703) passed all seven jobs on
a48a0ab7e8d39df749a4ea593253e5fcfc96f2b7 in 25 min 28 s.

[CI 49446236162](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49446236162) on f586a8a2725c0e3fc821dd2a9912f10de6edf346 was pending at local freeze.

Catalog batching CI had not started at local freeze.

On base 4b6de05, incremental check took 2 s and 23 focused tests
took 22 s. The debug build took 32 s and the comparison took
58 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (484 passed, 5 ignored). One release build took 676 s.
The 17 affected suites took 469 s on that release, with 412 paired
cases, 60 Connect-Web calls and 16 Rust checks. Full CI pending.

The initial debug comparison found a restore ordering mismatch. Emit
table and column comments before separate constraints and indexes, as
in the pinned catalog writer. Check comments in the database catalog, restore SQL, named object
definitions, editor previews and single and multi-file SDL. Preserve
Unicode and escaped quotes. The task comparison runs a failing change
before the successful write and a failed removal before successful
removal. Compare the live target, history, task logs and audit. Reject
an oversized column comment without overwriting the existing projection.
See database-sync, schema-export and task-ddl cases.
See benchmarks/results/m2-postgres-comments-* for timing and suite totals.

### 2026-12-15 PostgreSQL editor ordering and pagination

[CI 49446236162](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49446236162) passed all seven jobs on
f586a8a2725c0e3fc821dd2a9912f10de6edf346 in 26 min 17 s.

[CI 49449962929](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49449962929) on 4b6de0566b3346ca2ad3a00d49908808127e8f2c was pending at local freeze.

PostgreSQL comment CI had not started at local freeze.

On base f6b27c5, incremental check took 3 s and 11 focused tests
took 17 s. The focused loopback comparison took
94 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (485 passed, 5 ignored). One release build took 676 s.
The 12 affected suites took 185 s on that release, with 831 paired
cases, 204 Connect-Web calls and 15 Rust checks. Full CI pending.

The first focused test caught removal of OFFSET during row capping.
Replace only the numeric limit and retain the original suffix.
Use the focused loopback test executable for iteration. Exercise
ordinal ordering, NULL placement, offsets, request caps and policy limits
with the real Go server. Compare CSV, JSON, SQL and XLSX exports and the
original statement in history. Check JIT query and export grants against
modified sort and page text. See sql-query-cases.json. The separate
discovery fixture retains the known abrupt TLS close discrepancy.
See benchmarks/results/m2-editor-pages-* for timing and suite totals.

### 2026-12-15 Issuer discovery field order and TLS framing

[CI 49449962929](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49449962929) on 4b6de0566b3346ca2ad3a00d49908808127e8f2c was pending at local freeze.

PostgreSQL comment CI had not started at local freeze.

Editor pagination CI had not started at local freeze.

On base c5cd39f, incremental check took 3 s and 4 focused tests
took 47 s. The debug build took 48 s and the comparison took
19 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (486 passed, 5 ignored). One release build took 680 s.
The 8 affected suites took 102 s on that release, with 441 paired
cases, 68 Connect-Web calls and 0 Rust checks. Reviewed differences below. Full CI pending.

The fixture initially sent chunked framing under HTTP 1.0. Both
servers rejected the document. Send that case over HTTP 1.1.
The discovery comparison matched 79 of 80 cases including repeated keys,
case variants, ignored metadata, invalid values and cached responses.
Both clients accepted a complete chunked body and withheld the endpoint
for a body shorter than Content-Length. The existing unframed TLS close
still omits the endpoint only in Rust. The refresh suite retains its four
reviewed parser diagnostics and REST login retains the internal audit
agent difference. See auth-info-cases.json and the affected summaries.
See benchmarks/results/m2-issuer-discovery-* for timing and suite totals.

### 2026-12-15 Refresh failures after session consumption

[CI 49449962929](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49449962929) passed all seven jobs on
4b6de0566b3346ca2ad3a00d49908808127e8f2c in 27 min 10 s.

[CI 49453757656](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49453757656) on f6b27c5f4ceb81aa22497fcc3fa9ae2121eb7086 was pending at local freeze.

Editor pagination CI had not started at local freeze.

Issuer discovery CI had not started at local freeze.

On base 2a92c0d, incremental check took 3 s and 2 focused tests
took 48 s. The debug build took 49 s and the comparison took
25 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (488 passed, 5 ignored). One release build took 676 s.
The 12 affected suites took 156 s on that release, with 697 paired
cases, 176 Connect-Web calls and 0 Rust checks. Reviewed differences below. Full CI pending.

Refresh compared 113 records, including 12 malformed metadata responses in
JSON and protobuf. The four previously divergent profile and binding errors
now agree after normalizing Go's random spacing following the proto prefix.
Additional cases cover a multibyte prefix, negative integers, booleans and
a nested expression. Each failure consumed the token without creating a
replacement, sending cookies or inserting audit rows. See refresh-cases.json.
Unframed TLS shutdown during discovery and REST login audit agents remain
separate differences.
See benchmarks/results/m2-refresh-diagnostics-* for timing and suite totals.

### 2026-12-15 PostgreSQL review and execution of mixed tables

[CI 49453757656](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49453757656) passed all seven jobs on
f6b27c5f4ceb81aa22497fcc3fa9ae2121eb7086 in 25 min 47 s.

[CI 49457352933](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49457352933) on c5cd39f6d1a53e013e3e7e5ef328e8cc253f286c was pending at local freeze.

Issuer discovery CI had not started at local freeze.

Refresh diagnostics CI had not started at local freeze.

On base e362535, incremental check took 3 s and 39 focused tests
took 37 s. The debug build took 31 s and the comparison took
105 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (490 passed, 5 ignored). One release build took 677 s.
The 25 affected suites took 686 s on that release, with 561 paired
cases, 80 Connect-Web calls and 82 Rust checks. Full CI pending.

ReviewRun posts, retains and supersedes a missing-key finding across
changes to a composite key. The executor rolls back the table when duplicate
rows prevent replacement, then applies a valid sheet with nullable text,
boolean and date fields. After a target commit and worker loss the stale
replica path fails the run and keeps the projected columns and key order.
See review-findings-cases.json and task-ddl-cases.json.
See benchmarks/results/m2-mixed-key-tables-* for timing and suite totals.

### 2026-12-15 Retention and stale-run recovery under contention

[CI 49457352933](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49457352933) passed all seven jobs on
c5cd39f6d1a53e013e3e7e5ef328e8cc253f286c in 25 min 59 s.

[CI 49460927633](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49460927633) on 2a92c0d1960f0228d839a63852a083b2221c41c2 was pending at local freeze.

Refresh diagnostics CI had not started at local freeze.

Mixed table CI pending.

On base 8bbcdac, incremental check took 2 s and 39 focused tests
took 7 s. The debug build took 35 s and the comparison took
40 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (490 passed, 5 ignored). One release build took 679 s.
The 12 affected suites took 423 s on that release, with 244 paired
cases, 28 Connect-Web calls and 56 Rust checks. Full CI pending.

The previous debug binary left the token lock wait by 26 seconds while
Go remained blocked. After the change, both stopped during an initial lock
wait without deleting the session. Both waited through 26 seconds on restart.
Releasing the row allowed retention and all three stale-run scans to finish.
The fixture compared fifteen run rows, including approval versions, healthy
owners and completed runs. Ordinary expiration and an independent deletion
failure remain covered. See retention-cases.json.
See benchmarks/results/m2-cleaner-contention-* for timing and suite totals.

### 2026-12-15 Direct database change issue creation

[CI 49460927633](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49460927633) passed all seven jobs on
2a92c0d1960f0228d839a63852a083b2221c41c2 in 26 min 4 s.

[CI 49464503894](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49464503894) on e362535cd68c9b452e4b7de983a9282684df8ac7 was pending at local freeze.

Mixed table CI had not started at local freeze.

Cleaner contention CI pending.

On base 51074d4, incremental check took 11 s and 25 focused tests
took 61 s. The debug build took 64 s and the comparison took
46 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (490 passed, 5 ignored). One release build took 678 s.
The 19 affected suites took 356 s on that release, with 707 paired
cases, 112 Connect-Web calls and 75 Rust checks. Full CI pending.

The direct submission fixture compares plan defaults, required labels,
authorization, REST and Connect responses, audit and persisted activity.
Competing submissions to one plan produced one successful creation and
one conflict. A rejected insert left no issue, while a rejected activity
did not undo creation. A separate plan with a completed check and a held
review reached approval without a task. Completing review created a single
task. See issue-draft-cases.json and rollout-automatic-cases.json.
See benchmarks/results/m2-direct-issue-* for timing and suite totals.

### 2026-12-15 Issue submission notifications and grant retries

[CI 49464503894](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49464503894) passed all seven jobs on
e362535cd68c9b452e4b7de983a9282684df8ac7 in 25 min 28 s.

[CI 49467974327](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49467974327) on 8bbcdac5a3a2b051060112c41bf247545f3903e7 was pending at local freeze.

Cleaner contention CI had not started at local freeze.

Direct issue CI pending.

On base 80b4c99, incremental check took 11 s and 9 focused tests
took 57 s. The debug build took 63 s and the comparison took
181 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (490 passed, 5 ignored). One release build took 675 s.
The 24 affected suites took 406 s across release and licensed fixtures, with 955 paired
cases, 172 Connect-Web calls and 78 Rust checks. Full CI pending.

The debug comparison includes 54 s waiting for the shared lock during
disk deduplication. The first grant comparison returned the same policy
rows in different order. Ordering by both resource and policy type fixed
the fixture, retaining every binding and condition. The affected verifier
was rerun on the same binaries.

The separate loopback test paired the Go transport overlay with the
Rust test server. It covered 51 cases, 4 web calls and
42 posts per server. Eleven cases compared issue creation
messages across eight providers including both Teams formats. The draft
emitted only on submission. Duplicate creation failed with a conflict.
Both servers retried a failed Slack request with the same payload.
See project-delivery-cases.json. No live provider was contacted.

The grant fixtures compared creator denial, access activation, project IAM,
repeated calls, replacement under a row lock and failures on either side
of activation. Enterprise query and export fixtures compared the resulting
approval template and grant status. See issue-edit-cases.json and
access-grants-cases.json. Licensed fixtures use the synthetic verification
key and a separate test server.
See benchmarks/results/m2-issue-webhooks-* for timing and suite totals.

### 2026-12-15 PostgreSQL negation and prior backup


Cleaner contention CI pending.

Direct issue CI had not started at local freeze.

Issue webhooks CI pending.

On base b1f334c, incremental check took 3 s and 47 focused tests
took 35 s. The debug build took 35 s and the comparison took
122 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (492 passed, 5 ignored). One release build took 676 s.
The 23 affected suites took 582 s on that release, with 496 paired
cases, 60 Connect-Web calls and 79 Rust checks. Full CI pending.

Review retained and retired a null comparison under a negated group.
Task execution compared nullable booleans and reversed a write followed
by a duplicate insert. Prior backup selected one of two rows for a negated
range, and executing the rollback preview restored both original rows.
See review-findings-cases.json, task-pg-retry-cases.json,
task-pg-backup-cases.json and task-rollback-cases.json.
See benchmarks/results/m2-postgres-negation-* for timing and suite totals.

### 2026-12-15 Rollout webhook dispatch
[CI 49467974327](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49467974327) passed all seven jobs on
8bbcdac5a3a2b051060112c41bf247545f3903e7 in 28 min 12 s.

[CI 49471854100](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49471854100) on 51074d42757c263f7e5736f2e3352fc0398d5c71 was pending at local freeze.


Issue webhook CI pending.

Direct issue CI had not started at local freeze.

PostgreSQL negation CI pending.

On base 6eb7bad, incremental check took 16 s and 29 focused tests
took 77 s. The debug build took 82 s and the comparison took
107 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (492 passed, 5 ignored). One release build took 677 s.
The 25 affected suites took 490 s on that release, with 564 paired
cases, 76 Connect-Web calls and 17 Rust checks. Full CI pending.

The separate loopback verifier compared 61 cases and
4 Connect-Web calls with 52 posts per server.
A task skip completing a plan selected the last configured environment
across the tasks. Two failed attempts on the same plan yielded one
failure notification. The verifier compared actual provider JSON and
the persisted claim. See project-delivery-cases.json. The ten-minute
periodic HA check runs in CI.
See benchmarks/results/m2-rollout-notifications-* for timing and suite totals.

### 2026-12-15 PostgreSQL type modifiers across review, execution and export

[CI 49471854100](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49471854100) passed all seven jobs on
51074d42757c263f7e5736f2e3352fc0398d5c71 in 27 min 29 s.

[CI 49475623399](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49475623399) passed all seven jobs on
80b4c992f007fd0fe7b291e3556ed5acbe298011 in 26 min 56 s.

[CI 49479525253](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49479525253) on b1f334cc665923850086b62c43694230206a81d2 was pending at local freeze.

Rollout webhook CI had not started at local freeze.

On base 398cd84, incremental check took 9 s and 60 focused tests
took 50 s. The debug build took 54 s. The three successful comparisons took
203 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (494 passed, 5 ignored). One release build took 675 s.
The 21 affected suites took 587 s on that release, with 951 paired
cases, 184 Connect-Web calls and 98 Rust checks. Full CI pending.

Compare key drop and replacement through ReviewRun, transaction rollback,
schema history and restart with numeric, character and timestamp columns.
An initial comparison found that unary minus follows the cast. Preserve
SQLSTATE 22003 on Query, stop the batch and fail Export before writing.
Compare typed rows, column metadata, typed NULLs, UNION ALL and per-request
limits with Go. Check all four download formats, Connect-Web JSON and binary
clients, grant mismatch, query history and audit. Rust guards reject unsafe
casts before target access. See sql-query-cases.json. The local
database sync check covers the catalog. CI also exercises background sync.
See benchmarks/results/m2-editor-types-* for timing and suite totals.

### 2026-12-15 Grant approval conditions

[CI 49475623399](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49475623399) passed all seven jobs on
80b4c992f007fd0fe7b291e3556ed5acbe298011 in 26 min 56 s.

[CI 49479525253](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49479525253) on b1f334cc665923850086b62c43694230206a81d2 was pending at local freeze.

PostgreSQL types CI had not started at local freeze.

On base 11a38f4, incremental check took 11 s and 8 focused tests
took 52 s. The focused loopback comparison took
63 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (495 passed, 5 ignored). One release build took 675 s.
The 15 affected suites took 229 s on that release, with 921 paired
cases, 196 Connect-Web calls and 29 Rust checks. Full CI pending.

Compared project fallback, first-match order over reversed targets,
database environment override, role expiration and role retry against
licensed Go. Checked pending grants, issue payloads, audit and IAM effects.
The Go and Rust fixture servers use synthetic license material. See
access-grants-cases.json.
See benchmarks/results/m2-grant-rules-* for timing and suite totals.

### 2026-12-15 PostgreSQL scalar primary keys

[CI 49479525253](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49479525253) passed all seven jobs on
b1f334cc665923850086b62c43694230206a81d2 in 25 min 44 s.

[CI 49483326537](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49483326537) on 6eb7bad647e07ce3aec51c35eebc2ead883e237d was pending at local freeze.

Rollout webhook CI pending.

Grant conditions CI had not started at local freeze.

On base c1c4955, incremental check took 3 s and 49 focused tests
took 41 s. The debug build took 45 s. The three successful comparisons took
128 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (496 passed, 5 ignored). One release build took 678 s.
The 19 affected suites took 617 s on that release, with 470 paired
cases, 52 Connect-Web calls and 83 Rust checks. Full CI pending.

Compared default operator classes and key order for seven scalar columns
with pinned Go. Checked restore SQL, SDL, rejected collation, failed DDL
rollback and recovery after target commit. Reviewed new and synchronized
tables with mixed primary keys. See database-sync-cases.json,
task-ddl-cases.json and review-findings-cases.json.
See benchmarks/results/m2-postgres-keys-* for timing and suite totals.

### 2026-12-15 PostgreSQL typed schema previews

[CI 49483326537](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49483326537) passed all seven jobs on
6eb7bad647e07ce3aec51c35eebc2ead883e237d in 28 min 37 s.

[CI 49487758978](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49487758978) passed all seven jobs on
398cd84f571bc0c0319d36f871ba64baffceeeb2 in 30 min 24 s.

PostgreSQL primary key CI had not started at local freeze.

On base 939d754, incremental check took 3 s and 61 focused tests
took 39 s. The debug build took 41 s. The three successful comparisons took
28 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (501 passed, 5 ignored). One release build took 678 s.
The 19 affected suites took 612 s on that release, with 551 paired
cases, 76 Connect-Web calls and 87 Rust checks. Full CI pending.

The debug task and review checks used --preview-only. Release checks
included rollback, concurrent claims, restart during finding completion,
retention of an existing comment on retry and recovery after target commit.
Compared schema SQL, managed data, sync history, role checks, audit and web
responses with pinned Go. See database-metadata-cases.json,
task-ddl-cases.json and review-findings-cases.json.
See benchmarks/results/m2-postgres-type-diff-* for timing and suite totals.

### 2026-12-15 MySQL prior backup previews

[CI 49483326537](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49483326537) passed all seven jobs on
6eb7bad647e07ce3aec51c35eebc2ead883e237d in 28 min 37 s.

[CI 49487758978](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49487758978) passed all seven jobs on
398cd84f571bc0c0319d36f871ba64baffceeeb2 in 30 min 24 s.

Typed preview CI had not started at local freeze.

On base 8f922c2, incremental check took 10 s and 31 focused tests
took 54 s. The debug build took 58 s. The debug comparison took
16 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (502 passed, 5 ignored). One release build took 679 s.
The 11 affected suites took 236 s on that release, with 188 paired
cases, 28 Connect-Web calls and 6 Rust checks. Full CI pending.

Compared SQL, permission failures, no audit writes, statement ranges,
generated columns, ON UPDATE behavior, key failures, JSON and binary
Connect-Web responses on synthetic metadata. See task-rollback-cases.json.
Applied four paired preview statements on a private socket-only MySQL
8.4.13 server. Verified transaction rollback and committed data including
generated columns, ON UPDATE values and unaffected fields. Reproduce with
python3 benchmarks/apply_mysql_restore.py --prefix <mysql-usr> --cases
benchmarks/results/task-rollback-cases.json using an AlmaLinux MySQL 8.4
layout. See m2-mysql-restore-managed.json. This supplemental local check
ran after the frozen release gates. It took five seconds.

CI 49483326537 spent 995 s on rollout steps and 711 s on identity steps.
Move the baseline, DDL, backup, archive batch, backup restart and rollback
checks to the job containing metadata checks. These six steps took 144 s
in that run. The commands and artifact inputs remain identical. Look for
their results in differential-identity. Timing after the move is pending.
See benchmarks/results/m2-mysql-restore-* for timing and suite totals.

### 2026-12-15 MySQL instance preview and validation

[CI 49483326537](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49483326537) passed all seven jobs on
6eb7bad647e07ce3aec51c35eebc2ead883e237d in 28 min 37 s.

[CI 49487758978](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49487758978) passed all seven jobs on
398cd84f571bc0c0319d36f871ba64baffceeeb2 in 30 min 24 s.

MySQL rollback preview CI had not started at local freeze.

On base b742a6c, incremental check took 38 s and 5 focused tests
took 139 s. The debug build took 102 s. The debug comparisons took
27 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (503 passed, 5 ignored). One release build took 823 s.
The 11 affected suites took 178 s on that release, with 476 paired
cases, 108 Connect-Web calls and 10 Rust checks. Full CI pending.

Compared real MySQL previews with pinned Go on isolated synthetic metadata.
Checked permissions, project and shared resources, catalog filtering, password
redaction, validate-only state and Connect-Web results. See mysql-preview-cases.json
and pg-preview-cases.json. Local MySQL 8.4 uses --prefix with a private installation.
The lockfile adds 22 packages without changing existing versions.
After the dependency change, 26 superseded debug outputs totaling
10,976,059,392 bytes were retired after checking replacements, link
counts and open handles. The shared target and incremental cache remain.
See benchmarks/results/m2-mysql-preview-* for timing and suite totals.

### 2026-12-15 MySQL catalog synchronization

[CI 49496997900](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49496997900) passed all seven jobs on
c1c4955070dff75b135080b39f4acacc476ba93f in 24 min 14 s.

[CI 49501116259](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49501116259) on 939d754abb9ebe42005898071f2cb69d9d959a90 was pending at local freeze.

MySQL instance preview CI had not started at local freeze.

On base d5ac31c, incremental check took 10 s and 16 focused tests
took 54 s. The debug build took 57 s. The debug comparison took
23 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (504 passed, 5 ignored). One release build took 687 s.
The 14 affected suites took 307 s on that release, with 574 paired
cases, 132 Connect-Web calls and 15 Rust checks. Full CI pending.

The first queue check timed out. A direct Go sync reported missing PROCESS
for InnoDB discovery. Granted it only on the isolated server and rechecked
the original queue path before explicit sync. Compared catalog state, grants, permission denial, batch sync, empty database
dumps and a concurrent edit with pinned Go. Checked preservation of a stored
snapshot for unsupported table metadata. See mysql-preview-cases.json.
See benchmarks/results/m2-mysql-catalog-* for timing and suite totals.

### 2026-12-15 MySQL InnoDB schema projections

[CI 49496997900](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49496997900) passed all seven jobs on
c1c4955070dff75b135080b39f4acacc476ba93f in 24 min 14 s.

[CI 49501116259](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49501116259) passed all seven jobs on
939d754abb9ebe42005898071f2cb69d9d959a90 in 26 min 4 s.

MySQL catalog CI had not started at local freeze.

On base 25cb05d, incremental check took 11 s and 18 focused tests
took 65 s. The debug build took 75 s. The debug comparison took
28 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (506 passed, 5 ignored). One release build took 693 s.
The 14 affected suites took 305 s on that release, with 583 paired
cases, 132 Connect-Web calls and 15 Rust checks. Full CI pending.

Compared MySQL composite keys, generated columns, defaults, secondary
indexes, metadata and schema text after creation, alteration and repeated
refresh. Replayed the matched dump on MySQL and compared SHOW CREATE TABLE.
Unsupported JSON columns retain the previous snapshot.
See mysql-preview-cases.json.
See benchmarks/results/m2-mysql-tables-* for timing and suite totals.

### 2026-12-15 MySQL editor and downloads

[CI 49496997900](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49496997900) passed all seven jobs on
c1c4955070dff75b135080b39f4acacc476ba93f in 24 min 14 s.

[CI 49501116259](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49501116259) passed all seven jobs on
939d754abb9ebe42005898071f2cb69d9d959a90 in 26 min 4 s.

MySQL tables CI had not started at local freeze.

On base c57adcd, incremental check took 9 s and 23 focused tests
took 57 s. The debug build took 64 s. The debug comparison took
30 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (507 passed, 5 ignored). One release build took 692 s.
The 11 affected suites took 261 s on that release, with 813 paired
cases, 212 Connect-Web calls and 33 Rust checks. Full CI pending.

Compared literal batches, aliases, REST and Connect calls, source errors,
history, audit and four archive formats. Checked whole-batch rejection of
unsupported reads and writes. See mysql-preview-cases.json.
See benchmarks/results/m2-mysql-editor-* for timing and suite totals.

### 2026-12-15 PostgreSQL 18 editor constraints

[CI 49505752322](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49505752322)
failed on 8f922c2 during the second DiffMetadata in verify_task_ddl.py.
The same preview had passed on PostgreSQL 16.16. The unchanged diff path
reproduced HTTP 501 on isolated PostgreSQL 18.7 before this correction.

On base c1739ce, incremental check took 3 s and 7 focused tests
took 36 s. The debug build took 28 s. The debug comparison took
10 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (508 passed, 5 ignored). One release build took 692 s.
The 8 affected suites took 172 s on that release, with 253 paired
cases, 56 Connect-Web calls and 13 Rust checks. Full CI pending.

Ran affected differentials with PostgreSQL 18.7. Compared SQL, managed
values, task status, updated schema, history and audit across both edits.
The unit test also rejects custom constraint names and invalid nullability.
See benchmarks/results/m2-pg18-preview-* for timing and suite totals.

### 2026-12-15 MySQL review and migration prerequisites

[CI 49496997900](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49496997900) passed all seven jobs on
c1c4955070dff75b135080b39f4acacc476ba93f in 24 min 14 s.

[CI 49501116259](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49501116259) passed all seven jobs on
939d754abb9ebe42005898071f2cb69d9d959a90 in 26 min 4 s.

[CI 49514509299](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49514509299) on cd2d05c33e731108c208be4726d62ec4ade44b37 was pending at local freeze.

On base cd2d05c, incremental check took 3 s and 52 focused tests
took 42 s. The debug build took 14 s. The debug comparison took
40 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (509 passed, 5 ignored). One release build took 690 s.
The 16 affected suites took 457 s on that release, with 452 paired
cases, 32 Connect-Web calls and 75 Rust checks. Full CI pending.

The first executor comparison exposed backup lookup order. MySQL checks
for bbdataarchive before opening the driver. Verified missing, present and
skipped backups after correcting the error and log payload.
Compared review posting, retention, supersession and key additions.
The executor fixture compares PostgreSQL and MySQL separately with Go,
including cancellation before and during start, attempt logs, delivery
claims, replica ownership, history and audit.
See benchmarks/results/m2-mysql-review-* for timing and suite totals.

### 2026-12-15 MySQL database creation

[CI 49514509299](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49514509299) passed all seven jobs on
cd2d05c33e731108c208be4726d62ec4ade44b37 in 29 min 39 s.

This corrected revision includes the PostgreSQL 18 regression and the
MySQL scheduled refresh in the shared HA run.

[CI 49519975366](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49519975366) on 8ff46f3d8160d085d636f4870583c69d7f46386d was pending at local freeze.

On base 8ff46f3, incremental check took 3 s and 53 focused tests
took 37 s. The debug build took 41 s. The debug comparison took
26 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (510 passed, 5 ignored). One release build took 693 s.
The 16 affected suites took 530 s on that release, with 414 paired
cases, 52 Connect-Web calls and 15 Rust checks. Full CI pending.

Compared shared and project-scoped creation on separate MySQL targets.
Checked actual collation, ownership conflicts, rollback of failed reservations,
duplicate creation, cancellation while blocked and process loss after
the managed commit. See mysql-preview-cases.json.
See benchmarks/results/m2-mysql-create-* for timing and suite totals.

### 2026-12-15 MySQL transactional migrations

[CI 49519975366](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49519975366) passed all seven jobs on
8ff46f3d8160d085d636f4870583c69d7f46386d in 28 min 33 s.

[CI 49525142191](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49525142191) on 7f6255e79bd0f822a67f8927de920480ceee67dc was pending at local freeze.

On base 7f6255e, incremental check took 5 s and 54 focused tests
took 8 s. The debug build took 13 s. The debug comparison took
40 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (511 passed, 5 ignored). One release build took 692 s.
The 17 affected suites took 604 s on that release, with 382 paired
cases, 48 Connect-Web calls and 19 Rust checks. Full CI pending.

The initial debug run matched persisted rows but reported invalid connection
in the rollback log where Go recorded context canceled. Corrected the log
and waited for InnoDB LOCK WAIT before canceling. Matching the start of the
query in the process list proved unreliable in a second debug attempt.
Compared first-run baseline, insert, update, delete, duplicate-key
rollback and cancellation under a row lock on isolated targets. Checked
rows, command ranges, history, delivery and audit. See mysql-preview-cases.json.
See benchmarks/results/m2-mysql-dml-* for timing and suite totals.

### 2026-12-15 MySQL transfer recovery

[CI 49525142191](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49525142191) passed all seven jobs on
7f6255e79bd0f822a67f8927de920480ceee67dc in 25 min 54 s.

[CI 49529900530](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49529900530) on 59e5a0448daf6d8319680543ff6bb64b6bff05b6 was pending at local freeze.

On base 59e5a04, incremental check took 3 s and 55 focused tests
took 32 s. The debug build took 29 s. The debug comparison took
75 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (512 passed, 5 ignored). One release build took 694 s.
The 13 affected suites took 441 s on that release, with 233 paired
cases, 24 Connect-Web calls and 15 Rust checks. Full CI pending.

The first debug comparison found missing sync history and schema log events
for a sheet with a byte order mark. The corrected path records the snapshot.
The two crash fixtures initially reused a sheet hash and violated the fixture
primary key. Distinct isolation directives now exercise both phases.
Checked cancellation releases the earlier write lock and a lock timeout
rolls back once even with two project retries. Reused the isolated target
pair across creation and DML with fresh metadata for each.
Compared a READ COMMITTED transfer and its original byte ranges with two forced worker exits. One exit
interrupted the first response and rolled back the debit. The other
followed the managed commit and preserved the transfer once. Both
abandoned runs failed after heartbeat expiry and retained pending history.
See benchmarks/results/m2-mysql-recovery-* for timing and suite totals.

### 2026-12-15 MySQL independent statement commits

[CI 49529900530](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49529900530) passed all seven jobs on
59e5a0448daf6d8319680543ff6bb64b6bff05b6 in 27 min 59 s.

[CI 49534783944](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49534783944) on e77da45f8a2a55d3fd9fcf0eb2cf60d038fd2733 was pending at local freeze.

On base e77da45, incremental check took 4 s and 55 focused tests
took 39 s. The debug build took 26 s. The debug comparison took
98 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (512 passed, 5 ignored). One release build took 693 s.
The 9 affected suites took 369 s on that release, with 164 paired
cases, 20 Connect-Web calls and 12 Rust checks. Full CI pending.

Compared successful independent writes, duplicate-key failure, cancellation
under contention and restart at the first response. The debit survived the
interruption once. The credit was never applied. Compared statement ranges,
response logs, persisted rows, task status, history, audit and delivery.
See benchmarks/results/m2-mysql-autocommit-* for timing and suite totals.

### 2026-12-15 MySQL additive schema migrations

[CI 49534783944](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49534783944) passed all seven jobs on
e77da45f8a2a55d3fd9fcf0eb2cf60d038fd2733 in 27 min 48 s.

[CI 49539946378](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49539946378) on 929bc1f2e1007007a3c8cd25387c83de46f6afb9 was pending at local freeze.

On base 929bc1f, incremental check took 16 s and 56 focused tests
took 79 s. The debug build took 83 s. The debug comparison took
137 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (513 passed, 5 ignored). One release build took 695 s.
The 11 affected suites took 579 s on that release, with 256 paired
cases, 40 Connect-Web calls and 19 Rust checks. Full CI pending.

Compared table creation, data insertion, column and index additions,
duplicate table, column and index errors, and restart after schema sync.
Checked SHOW CREATE TABLE, stored data, schema projection, history links,
command ranges, task status, audit and webhook delivery.
See benchmarks/results/m2-mysql-ddl-* for timing and suite totals.

### 2026-12-15 MySQL versioned releases

[CI 49539946378](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49539946378) passed all seven jobs on
929bc1f2e1007007a3c8cd25387c83de46f6afb9 in 28 min 3 s.

[CI 49545232808](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49545232808) on 68817525cff6d2573d00ed0f43bab9ef72b7a4e7 was pending at local freeze.

On base 6881752, incremental check took 4 s and 56 focused tests
took 11 s. The debug build took 35 s. The debug comparison took
151 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (513 passed, 5 ignored). One release build took 695 s.
The 12 affected suites took 489 s on that release, with 253 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

The first debug restart check still expected one ledger row after the release
added a second. The fixture now checks both balances and both defaults.
Compared a three-file release through duplicate failure, retry and replay.
Checked a non-idempotent debit, insert, index, persisted revisions,
release pointer, task log API, snapshots and delivery.
See benchmarks/results/m2-mysql-release-* for timing and suite totals.

### 2026-12-15 MySQL prior backup execution

[CI 49545232808](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49545232808) passed all seven jobs on
68817525cff6d2573d00ed0f43bab9ef72b7a4e7 in 27 min 53 s.

[CI 49550808563](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49550808563) on 9ef26e64cb476478f06f9c9ba663cc27139519f0 was pending at local freeze.

On base 9ef26e6, incremental check took 2 s and 56 focused tests
took 29 s. The debug build took 14 s. The debug comparison took
46 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (513 passed, 5 ignored). One release build took 694 s.
The 11 affected suites took 577 s on that release, with 261 paired
cases, 36 Connect-Web calls and 19 Rust checks. Full CI pending.

The first comparison showed MySQL backup columns start at one. Corrected
the stored and API positions. Applied generated restore SQL in a disposable
transaction and confirmed the original rows before rolling it back.
Compared missing archive, explicit skip, insert, update and delete.
Checked the live source and archive rows, table comment, log API,
persisted task result, audit count, delivery and history. Compared
generated names after validating their timestamp and source suffix.
See benchmarks/results/m2-mysql-backup-* for timing and suite totals.

### 2026-12-15 MySQL multi-statement backup

[CI 49550808563](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49550808563) passed all seven jobs on
9ef26e64cb476478f06f9c9ba663cc27139519f0 in 26 min 17 s.

[CI 49556224642](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49556224642) on 0ef675adc36c38f831f671a671ccc4e665edb7f7 was pending at local freeze.

On base 0ef675a, incremental check took 3 s and 56 focused tests
took 34 s. The debug build took 38 s. The debug comparison took
65 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (513 passed, 5 ignored). One release build took 694 s.
The 8 affected suites took 435 s on that release, with 202 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

Compared repeated keys, multiline statements, deletes including a
missing key, insert-only batches and mixed mutation rejection. Applied
the generated rollback SQL and verified all original rows before rolling
back that restore.
See benchmarks/results/m2-mysql-batch-backup-* for timing and suite totals.

### 2026-12-15 MySQL review of migration sheets

[CI 49556224642](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49556224642) passed all seven jobs on
0ef675adc36c38f831f671a671ccc4e665edb7f7 in 27 min 26 s.

[CI 49561900668](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49561900668) on 8d3712b123db7ada83d535aaf68409fe7046d9c1 was pending at local freeze.

On base 8d3712b, incremental check took 2 s and 56 focused tests
took 38 s. The debug build took 34 s. The debug comparison took
8 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (513 passed, 5 ignored). One release build took 695 s.
The 8 affected suites took 230 s on that release, with 334 paired
cases, 28 Connect-Web calls and 72 Rust checks. Full CI pending.

Compared MySQL table reviews and compound predicates through posting,
retaining and superseding issue comments. Verified audit history, source
positions and the issue API alongside existing recovery cases.
See benchmarks/results/m2-mysql-review-sheets-* for timing and suite totals.

### 2026-12-15 Nested review conditions and automatic rollout

Previous integration CI pending.

MySQL migration sheet review CI had not started at local freeze.

On base 375f9d8, incremental check took 2 s and 57 focused tests
took 38 s. The debug build took 41 s. The debug comparison took
11 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (514 passed, 5 ignored). One release build took 693 s.
The 8 affected suites took 232 s on that release, with 351 paired
cases, 28 Connect-Web calls and 72 Rust checks. Full CI pending.

Compared the review and issue APIs across nested predicates, literal
lists, negation, MySQL XOR and null-safe equality. Checked open threads
blocking rollout, retirement on edit, task sheet hash and heartbeat.
Interrupted MySQL review completion and compared restart with Go.
See benchmarks/results/m2-mysql-review-conditions-* for timing and suite totals.

### 2026-12-15 MySQL prior backup cancellation

[CI 49561900668](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49561900668) passed all seven jobs on
8d3712b123db7ada83d535aaf68409fe7046d9c1 in 29 min 44 s.

The nested review CI covers both 375f9d8 and 506ebbc in a single push.

[CI 49568300810](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49568300810) on 506ebbc8dd0c8206183feff932c49c81378be972 was pending at local freeze.

On base 506ebbc, incremental check took 12 s and 57 focused tests
took 52 s. The debug build took 68 s. The debug comparison took
24 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (514 passed, 5 ignored). One release build took 693 s.
The 8 affected suites took 453 s on that release, with 204 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

The first standalone comparison expected only backup logs. Go also
recorded initial schema sync on a fresh target. The corrected fixture
checks both sync events on a fresh target and reuses the debug binary.
The first release comparison timed out waiting for a row lock after
creating the source table after baseline sync. Moved both test tables
before sync. The 11 backup cases then passed in 80 s on the unchanged
release. Suite totals above cover successful runs and exclude retries.

Held a source row in InnoDB, checked unauthenticated denial, then
canceled the blocked archive copy with the owner API. Compared task
logs, audit counts, empty archive, original row and changelog state.
Killed each fixture server after archive commit with its completion log
blocked. Expired the owner heartbeat and restarted both servers. Each
marked the attempt failed without replay, preserving the two archived
rows, both originals and the initial backup log.
See benchmarks/results/m2-mysql-backup-cancel-* for timing and suite totals.

### 2026-12-15 MySQL generated columns in prior backups

[CI 49568300810](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49568300810) passed all seven jobs on
506ebbc8dd0c8206183feff932c49c81378be972 in 28 min 7 s.

The nested review CI covers both 375f9d8 and 506ebbc in a single push.

[CI 49574629929](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49574629929) on 0042c4afc6ebb52bb4d2b8dd8b08811deef4b01b was pending at local freeze.

On base 0042c4a, incremental check took 3 s and 58 focused tests
took 38 s. The debug build took 39 s. The debug comparison took
94 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (515 passed, 5 ignored). One release build took 700 s.
The 8 affected suites took 462 s on that release, with 206 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

Compared keyed updates and deletes with stored and virtual columns.
Verified archive values, rollback preview authorization, writable
projection and restored generated values inside a rolled back transaction.
See benchmarks/results/m2-mysql-generated-backup-* for timing and suite totals.

### 2026-12-15 MySQL key lists and rollback

[CI 49574629929](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49574629929) passed all seven jobs on
0042c4afc6ebb52bb4d2b8dd8b08811deef4b01b in 29 min 57 s.



[CI 49581380619](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49581380619) on 9983e539f1533a89c233e4926879cb4dca92d50f was pending at local freeze.

On base 9983e53, incremental check took 3 s and 59 focused tests
took 47 s. The debug build took 49 s. The debug comparison took
104 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (516 passed, 5 ignored). One release build took 704 s.
The 8 affected suites took 469 s on that release, with 208 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

Compared updates and deletes with duplicate, missing and negative keys.
Verified archive contents, rollback SQL execution, blocked copy cancellation
and recovery after a durable copy with overlapping key lists.
See benchmarks/results/m2-mysql-key-lists-* for timing and suite totals.

### 2026-12-15 MySQL bulk inserts

[CI 49581380619](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49581380619) passed all seven jobs on
9983e539f1533a89c233e4926879cb4dca92d50f in 28 min 2 s.



MySQL key list CI had not started at local freeze.

On base 707a955, incremental check took 3 s and 60 focused tests
took 43 s. The debug build took 48 s. The debug comparison took
123 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (517 passed, 5 ignored). One release build took 695 s.
The 12 affected suites took 703 s on that release, with 448 paired
cases, 40 Connect-Web calls and 87 Rust checks. Full CI pending.

The initial MySQL run stopped after DDL recovery because the fixture
still expected two rows. The new release inserts a third row on retry.
Checked all three persisted values and their new default column on the
same binary. Timings cover the passing run and exclude the failed attempt.

Compared bulk review and thread supersession, insert-only prior backup,
duplicate keys within a statement and after a successful statement in
the same transaction, and a failed versioned file followed by retry.
See benchmarks/results/m2-mysql-bulk-insert-* for timing and suite totals.

### 2026-12-15 CI timing before redistributing database checks

On the last four green runs, identity took [1255, 1070, 1129, 1158] seconds
in chronological order. On 0042c4a the two schema checks took 82 seconds
and four backup and rollback checks took 63 seconds. Moved the first
pair to catalog and the other four to rollout. Compared all 226 workflow
steps as a multiset and checked job dependencies, artifact paths and
the order of the remaining steps. The build and HA timer are unchanged.
See benchmarks/results/m2-ci-balance-before.json for individual job times.
The first integrated CI includes the key list and bulk insert commits.
Timing and full verification on the combined revision remain pending.

### 2026-12-16 MySQL transactions across tables

The combined CI covers key lists, bulk inserts and workflow scheduling.

[CI 49591748162](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49591748162) on 8944c92da546d9bec5b10eaf30c98dee7f52bd38 was pending at local freeze.

On base 8944c92, incremental check took 4 s and 61 focused tests
took 43 s. The debug build took 48 s. The debug comparison took
158 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (518 passed, 5 ignored). One release build took 695 s.
The 8 affected suites took 490 s on that release, with 211 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

Compared accounts and transfer rows after commit, duplicate key
rollback, cancellation under lock, and restart on either side of commit.
Verified task logs, synchronized metadata, audit and webhook state.
See benchmarks/results/m2-mysql-multi-table-* for timing and suite totals.

### 2026-12-16 MySQL archive groups

[CI 49591748162](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49591748162) passed all seven jobs on
8944c92da546d9bec5b10eaf30c98dee7f52bd38 in 27 min 56 s.

[CI 49598403670](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49598403670) on bd52dd9e9b9df60a056f19cd1c49963a7e71e4d8 was pending at local freeze.

On base bd52dd9, incremental check took 4 s and 61 focused tests
took 39 s. The debug build took 46 s. The debug comparison took
142 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (518 passed, 5 ignored). One release build took 695 s.
The 8 affected suites took 509 s on that release, with 213 paired
cases, 28 Connect-Web calls and 15 Rust checks. Full CI pending.

After redistribution the slowest differential job took 1005 s against
a median of 1143.5 s across the four prior runs. Total CI took 1676 s
against a median of 1735.5 s. Runner and build times vary. This single
observation does not establish a sustained speedup. See the before and
after files in benchmarks/results/m2-ci-balance-*.

Compared interleaved writes on two tables, archive order and values,
API authorization and generated restore SQL. Verified all rows after
restore and rejection before DDL for a mixed second group.
See benchmarks/results/m2-mysql-archive-groups-* for timing and suite totals.

### 2026-12-16 MySQL mixed writes and durable prefixes

[CI 49598403670](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49598403670) passed all seven jobs on
bd52dd9e9b9df60a056f19cd1c49963a7e71e4d8 in 30 min 28 s.

[CI 49605056017](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49605056017) on dd9f7d720e892f0dee56620165c2e799960678a5 was pending at local freeze.

On base dd9f7d7, incremental check took 4 s and 63 focused tests
took 47 s. The debug build took 52 s. The debug comparison took
141 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (520 passed, 5 ignored). One release build took 694 s.
The 5 affected suites took 400 s on that release, with 185 paired
cases, 28 Connect-Web calls and 11 Rust checks. Full CI pending.

Compared interleaved inserts, updates and deletes across two InnoDB
tables. Verified the generated restore against actual rows. A duplicate key
rolled back both writes and left prior copies intact. Cancellation during
the second copy preserved the first copy. Restart after both copies left
the source unchanged. With txn-mode off, cancellation, duplicate keys
and process loss preserved earlier committed commands.
See benchmarks/results/m2-mysql-mixed-archive-* for timing and suite totals.

### 2026-12-16 MySQL release schema dependencies

[CI 49605056017](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49605056017) passed all seven jobs on
dd9f7d720e892f0dee56620165c2e799960678a5 in 29 min 42 s.

[CI 49611373773](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49611373773) on 4d8777bfaf42d3fe11cdbd20fae18831f48d00fc was pending at local freeze.

On base 4d8777b, incremental check took 3 s and 64 focused tests
took 41 s. The debug build took 48 s. The debug comparison took
159 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (521 passed, 5 ignored). One release build took 694 s.
The 7 affected suites took 478 s on that release, with 163 paired
cases, 20 Connect-Web calls and 8 Rust checks. Full CI pending.

Compared CREATE, ALTER and index sheets requesting prior backup.
The six-file release created a table, added a column and wrote to both
columns before a later duplicate key stopped the run. Retry skipped
four applied versions. The final run applied no files. Checked managed
rows, revisions, schema snapshots, release metadata, API logs and the
absence of archive copies for versioned files.
See benchmarks/results/m2-mysql-release-schema-* for timing and suite totals.

### 2026-12-16 Versioned retries after sheet retirement

[CI 49611373773](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49611373773) passed all seven jobs on
4d8777bfaf42d3fe11cdbd20fae18831f48d00fc in 28 min 25 s.

[CI 49617363242](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49617363242) on ed1ce356298b97ec854669f03c1d527bfb70e213 was pending at local freeze.

On base ed1ce35, incremental check took 3 s and 64 focused tests
took 11 s. The debug build took 41 s. The debug comparison took
33 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (521 passed, 5 ignored). One release build took 696 s.
The 6 affected suites took 473 s on that release, with 163 paired
cases, 20 Connect-Web calls and 8 Rust checks. Full CI pending.

Removed the project reference for the first applied PostgreSQL file
and four applied MySQL files before retry. Compared partial failure,
resumption and all-applied execution, including command logs, revision
history and durable rows. The PostgreSQL verifier also checks permission
denial, cancellation and crash recovery. A revision recorded at claim
prevented replay of a committed insert after restart.
See benchmarks/results/m2-versioned-resume-* for timing and suite totals.

### 2026-12-16 MySQL review of additive DDL

[CI 49617363242](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49617363242) on ed1ce356298b97ec854669f03c1d527bfb70e213 was pending at local freeze.

Versioned retry CI had not started at local freeze.

On base 9171c9b, incremental check took 3 s and 65 focused tests
took 49 s. The debug build took 51 s. The debug comparison took
11 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (522 passed, 5 ignored). One release build took 696 s.
The 7 affected suites took 531 s on that release, with 379 paired
cases, 36 Connect-Web calls and 78 Rust checks. Full CI pending.

Compared a keyless CREATE followed by an integer column, index and
bulk insert. Repeating the review retained the finding. Adding a primary
key cleared it. Also checked that an unfiltered delete after additive DDL
still produces a finding and that a WHERE clause clears it.
See benchmarks/results/m2-mysql-review-additions-* for timing and suite totals.

### 2026-12-16 Release revision changes during claim

[CI 49623279605](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49623279605) passed all seven jobs on
9171c9b9d91109c2923842d4c3fdbbf5cb2f2cbf in 29 min 21 s.

Review additions CI had not started at local freeze.

On base 7dae337, incremental check took 4 s and 65 focused tests
took 10 s. The debug build took 34 s. The debug comparison took
39 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (522 passed, 5 ignored). One release build took 698 s.
The 6 affected suites took 489 s on that release, with 164 paired
cases, 20 Connect-Web calls and 8 Rust checks. Full CI pending.

The PostgreSQL fixture registered a committed insert at claim after
a crash and later retired the last revision at another claim. Only the
last file ran on each attempt. The MySQL fixture retired a debit at
claim after restart and checked the resulting amount and replacement
revision. Compared logs, database effects, audit and delivery.
See benchmarks/results/m2-release-reconcile-* for timing and suite totals.

### 2026-12-16 MySQL query and export pages

Review additions 7dae337 shipped with resolution of release races in efd7ef3.

[CI 49629649391](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49629649391) on efd7ef355d42c076419450d46e3e29c075c5fbd7 was pending at local freeze.

On base efd7ef3, incremental check took 10 s and 23 focused tests
took 55 s. The debug build took 56 s. The debug comparison took
28 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (522 passed, 5 ignored). One release build took 694 s.
The 6 affected suites took 458 s on that release, with 661 paired
cases, 152 Connect-Web calls and 32 Rust checks. Full CI pending.

Checked ordered pages, request caps, offsets beyond the last row,
nullable values, duplicate rows, quoted delimiters and the arm bound.
Compared history, audit, CSV, JSON, SQL, XLSX and Connect-Web results.
Rejected mixed reads and writes before opening a target connection.
See benchmarks/results/m2-mysql-query-pages-* for timing and suite totals.

### 2026-12-16 MySQL literal query plans

[CI 49629649391](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49629649391) passed all seven jobs on
efd7ef355d42c076419450d46e3e29c075c5fbd7 in 28 min 1 s.

[CI 49635471248](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49635471248) on 1d8900baacb524f9466ed2b4a37fdef9be37f185 was pending at local freeze.

On base 1d8900b, incremental check took 3 s and 24 focused tests
took 42 s. The debug build took 39 s. The debug comparison took
27 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (523 passed, 5 ignored). One release build took 699 s.
The 6 affected suites took 467 s on that release, with 671 paired
cases, 160 Connect-Web calls and 35 Rust checks. Full CI pending.

Initial debug comparison returned 501 for the textual MEDIUM_BLOB
partitions column. Verified the wire type on loopback MySQL and added
a binary collation guard. The retry passed 69 cases and 28 web calls.
Compared default and JSON plans, request caps, batches, member access,
anonymous requests, unsupported formats, history and redacted audit.
Checked Connect-Web in JSON and binary mode. Rejected table access,
mixed writes and EXPLAIN ANALYZE outside the projection grammar.
See benchmarks/results/m2-mysql-explain-* for timing and suite totals.

### 2026-12-16 Typed MySQL editor results

[CI 49635471248](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49635471248) passed all seven jobs on
1d8900baacb524f9466ed2b4a37fdef9be37f185 in 28 min 11 s.

[CI 49641359311](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49641359311) on 708aa58630299f87139bb283e36a1cc905ce74c8 was pending at local freeze.

On base 708aa58, incremental check took 10 s and 26 focused tests
took 53 s. The debug build took 55 s. The debug comparison took
32 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (525 passed, 5 ignored). One release build took 696 s.
The 6 affected suites took 171 s on that release, with 629 paired
cases, 164 Connect-Web calls and 39 Rust checks. Full CI pending.

The debug run passed 81 paired cases, 32 Connect-Web calls and 17 Rust
guards in 32 s. Compared signed integers, unsigned values above the
JavaScript safe range, decimal scale, leap day, pre-epoch DATETIME(6),
TIME(6), CHAR, typed nulls, ordered pages and JSON plans. Checked
history, audit, access and CSV, SQL, JSON and XLSX output. The local
MySQL run used --editor-only. Worker and restart suites run in full CI.
See benchmarks/results/m2-mysql-typed-editor-* for timing and suite totals.

### 2026-12-16 MySQL backup with transaction directives

[CI 49641359311](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49641359311) passed all seven jobs on
708aa58630299f87139bb283e36a1cc905ce74c8 in 30 min 7 s.

[CI 49647535508](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49647535508) on 66fd94b81b199a8962445162139d35ccfb95c748 was pending at local freeze.

On base 66fd94b, incremental check took 15 s and 67 focused tests
took 69 s. The debug build took 75 s. The debug comparison took
154 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (527 passed, 5 ignored). One release build took 693 s.
The 8 affected suites took 530 s on that release, with 253 paired
cases, 44 Connect-Web calls and 26 Rust checks. Full CI pending.

The backup-only debug run passed 25 paired cases in 154 s.
Compared multi-table archives, positions, task logs, history, webhooks
and rollback preview after explicit isolation. Verified a duplicate key
failure with atomic rollback and with independently committed changes.
The MySQL suite also covers cancellation and interrupted archive recovery.
See benchmarks/results/m2-mysql-archive-directives-* for timing and suite totals.

### 2026-12-16 MySQL bulk insert columns

[CI 49647535508](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49647535508) passed all seven jobs on
66fd94b81b199a8962445162139d35ccfb95c748 in 27 min 24 s.

[CI 49653059966](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49653059966) on 644141778300dc2cb63ca4852c8c867108a0a6fa was pending at local freeze.

On base 6441417, incremental check took 3 s and 68 focused tests
took 47 s. The debug build took 56 s. The debug comparison took
176 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (528 passed, 5 ignored). One release build took 696 s.
The 9 affected suites took 603 s on that release, with 486 paired
cases, 60 Connect-Web calls and 92 Rust checks. Full CI pending.

The debug comparison passed 39 review cases in 14 s and 24 DML cases
in 162 s. Compared findings before and after key correction, reordered
integer columns following ALTER, duplicate key rollback and retry after
earlier sheet references were retired. Compared every stored fee, task
log and version, including the all-applied retry.
See benchmarks/results/m2-mysql-insert-columns-* for timing and suite totals.

### 2026-12-16 MySQL multi-column updates

[CI 49653059966](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49653059966) passed all seven jobs on
644141778300dc2cb63ca4852c8c867108a0a6fa in 28 min 6 s.

[CI 49658738951](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49658738951) on dad896e927a0585b4bedbb317637879bdaed2a96 was pending at local freeze.

On base dad896e, incremental check took 3 s and 69 focused tests
took 45 s. The debug build took 49 s. The debug comparison took
162 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (529 passed, 5 ignored). One release build took 699 s.
The 12 affected suites took 685 s on that release, with 518 paired
cases, 64 Connect-Web calls and 94 Rust checks. Full CI pending.

Debug passed 42 review cases in 10 s and 26 backup cases in 152 s.
Compared missing WHERE and NULL findings with corrections. Repeated
changes to amount and fee share a prior copy. Compared archived values,
column order, rollback preview and rows restored inside a transaction.
See benchmarks/results/m2-mysql-update-columns-* for timing and suite totals.

### 2026-12-16 MySQL schema export

[CI 49658738951](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49658738951) on dad896e927a0585b4bedbb317637879bdaed2a96 was pending at local freeze.

Multi-column update CI had not started at local freeze.

On base 3a23682, incremental check took 17 s and 15 focused tests
took 78 s. The debug build took 86 s. The debug comparison took
8 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (531 passed, 5 ignored). One release build took 695 s.
The 6 affected suites took 140 s on that release, with 269 paired
cases, 76 Connect-Web calls and 9 Rust checks. Full CI pending.

The debug run passed 60 paired cases and 24 Connect-Web calls in 8 s.
Compared MySQL draft previews, stored definitions, generated columns,
key order, single-file SDL and ZIP contents. Checked anonymous and
denied requests, unchanged metadata, audit and both Connect-Web modes.
See benchmarks/results/m2-mysql-schema-export-* for timing and suite totals.

### 2026-12-16 MySQL schema synchronization and DDL

[CI 49664734460](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49664734460) on 3a236824df2538c2e2bf3c3373185e7392a98277 was pending at local freeze.

Schema export CI had not started at local freeze.

On base 9d4485f, incremental check took 10 s and 16 focused tests
took 56 s. The debug build took 61 s. The debug comparison took
27 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (532 passed, 5 ignored). One release build took 697 s.
The 8 affected suites took 570 s on that release, with 377 paired
cases, 100 Connect-Web calls and 26 Rust checks. Full CI pending.

Initial debug restore failed with MySQL 1227. The fixture now uses a
separate importer for SESSION_VARIABLES_ADMIN on disposable MySQL.
The application user retains its original grants. On the same binaries,
the retry passed 93 pairs and 32 web calls in 27 s.
Compared raw dumps, persisted metadata, table and database definitions
and SDL files before and after index visibility changes. Restored the dump
into a separate database and compared SHOW CREATE TABLE for four tables.
The full MySQL suite covers task execution, cancellation and restart.
See benchmarks/results/m2-mysql-sync-definition-* for timing and suite totals.

### 2026-12-16 MySQL synchronized constraints

[CI 49664734460](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49664734460) passed all seven jobs on
3a236824df2538c2e2bf3c3373185e7392a98277 in 29 min 47 s.

The schema export and sync commits were published as one integration on
e8f7c38. The parent 9d4485f has local evidence only.

[CI 49670311654](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49670311654) on e8f7c380e2a7323b690f357c1f6305f771c322c5 was pending at local freeze.

On base e8f7c38, incremental check took 10 s and 32 focused tests
took 58 s. The debug build took 60 s. The debug comparison took
35 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (534 passed, 5 ignored). One release build took 700 s.
The 10 affected suites took 680 s on that release, with 631 paired
cases, 112 Connect-Web calls and 47 Rust checks. Full CI pending.

The debug comparison passed 96 paired cases and 32 web calls in 35 s.
Compared composite keys and check enforcement across persisted metadata,
schema reads, SDL and a restored dump on disposable MySQL. Verified a
second sync after dropping a key and check, and compared SHOW CREATE TABLE
for five tables. The full driver suite includes cancellation and restart.
See benchmarks/results/m2-mysql-sync-constraints-* for timing and suite totals.

### 2026-12-16 MariaDB preview and catalog sync

[CI 49670311654](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49670311654) passed all seven jobs on
e8f7c380e2a7323b690f357c1f6305f771c322c5 in 26 min 47 s.

[CI 49675057110](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49675057110) on d196408fde40e88394a0c10da01b3587e06bf81e was pending at local freeze.

On base d196408, incremental check took 10 s and 23 focused tests
took 53 s. The debug build took 59 s. The debug comparison took
16 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (535 passed, 5 ignored). One release build took 700 s.
The 7 affected suites took 262 s on that release, with 278 paired
cases, 84 Connect-Web calls and 24 Rust checks. Full CI pending.

Compared disposable MariaDB 10.11 with the pinned Go backend through
Connect, REST and Connect-Web. Checked masked validation, authorization,
audit, concurrent instance edits, database selection, empty schema
metadata and dump bytes. The local MySQL check uses --editor-only.
CI runs the complete MySQL verifier in the probes job. A first PostgreSQL
web check exposed a missing default engine in the shared client. Restored
the PostgreSQL default for omitted arguments and resumed from that suite
using the same verified binaries. The suite totals include successful runs
only. The retry began 26 seconds after the first attempt started.
See benchmarks/results/m2-mariadb-preview-* for timing and suite totals.

### 2026-12-16 MariaDB SQL editor

[CI 49675057110](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49675057110) passed all seven jobs on
d196408fde40e88394a0c10da01b3587e06bf81e in 26 min 16 s.

The MariaDB preview parent f14d849 has local evidence only. Both MariaDB commits share a single integration run on the child revision.

On base f14d849, incremental check took 3 s and 25 focused tests
took 29 s. The debug build took 37 s. The debug comparison took
21 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (535 passed, 5 ignored). One release build took 700 s.
The 7 affected suites took 171 s on that release, with 580 paired
cases, 152 Connect-Web calls and 52 Rust checks. Full CI pending.

The first debug pass exposed independent database clocks and a plan
format mismatch. Validate the stored UTC time and require the matching
API and audit fields to agree with it. Plain MariaDB EXPLAIN returns
TEXT while MySQL uses the session default. The initial incremental
check, focused tests and debug build took 4, 44 and 42 seconds before
the fix. The successful debug totals above exclude failed comparisons.
The elapsed time from the first check to a passing debug run was 325 s.

Compared connection creation, source changes, forced rollback, typed
projections, pagination, query plans, CSV, JSON, SQL
and XLSX exports, user permissions, audit and history. The local MySQL
comparison uses --editor-only. The broader matrix runs in CI.
See benchmarks/results/m2-mariadb-editor-* for timing and suite totals.

### 2026-12-16 MariaDB table snapshots

The parent f14d849 has local evidence. The combined MariaDB CI revision is 19111b1.

[CI 49680215566](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49680215566) on 19111b19f2b3ab09e142f924c42b40ebbf34566d was pending at local freeze.

On base 19111b1, incremental check took 10 s and 24 focused tests
took 57 s. The debug build took 64 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (536 passed, 5 ignored). One release build took 700 s.
The 7 affected suites took 226 s on that release, with 393 paired
cases, 132 Connect-Web calls and 43 Rust checks. Full CI pending.

The first Clippy check requested a let-chain in the default parser.
The debug comparison predates that syntax change. The final version
ran through fmt, strict Clippy, workspace tests and release comparisons.
Compared MariaDB InnoDB metadata and dumps, restored both tables in
a separate database, compared SHOW CREATE TABLE and synchronized after
dropping an index. An unsupported constraint leaves the projection
intact. The local MySQL comparison uses --editor-only.
See benchmarks/results/m2-mariadb-tables-* for timing and suite totals.

### 2026-12-16 MariaDB constraints and DDL

[CI 49680215566](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49680215566) passed all seven jobs on
19111b19f2b3ab09e142f924c42b40ebbf34566d in 30 min 6 s.

The MariaDB tables parent 0a1c2a9 has local evidence. Its changes are included in the combined constraint integration.

On base 0a1c2a9, incremental check took 10 s and 24 focused tests
took 58 s. The debug build took 65 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (536 passed, 5 ignored). One release build took 701 s.
The 7 affected suites took 213 s on that release, with 400 paired
cases, 132 Connect-Web calls and 43 Rust checks. Full CI pending.

A first debug assertion incorrectly expected DROP FOREIGN KEY to
remove the supporting index. Both implementations preserved that index.
Checked the absence of the constraint and presence of the index on
the same binaries. Compared composite references, column and table checks, stored
metadata, DDL reads, SDL errors and four restored tables. Repeated sync
after dropping a key and a check, then tested snapshot preservation on
a non-InnoDB table. The local MySQL comparison uses --editor-only.
See benchmarks/results/m2-mariadb-constraints-* for timing and suite totals.

### 2026-12-16 MariaDB creation worker

The parent 0a1c2a9 has local evidence. Its integration revision was e9aa437.

[CI 49686721799](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49686721799) passed all seven jobs on
e9aa43794134e477983f85eb2bfe48e806b3516d in 30 min 0 s.

On base e9aa437, incremental check took 3 s and 4 focused tests
took 37 s. The debug build took 42 s. The debug comparison took
13 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (537 passed, 5 ignored). One release build took 699 s.
The 5 affected suites took 131 s on that release, with 160 paired
cases, 36 Connect-Web calls and 20 Rust checks. Full CI pending.

Compared shared and project creation, duplicate names, failed
reservations, cancellation and restart after managed DDL on two
MariaDB targets. The local MySQL check uses --create-only.

CI 49680215566 took 30 min 6 s. Catalog ran for 18 min 19 s and probes
for 18 min 9 s, while identity took 12 min 26 s. Move the user lifecycle
checks and database sync to identity. All verifier commands and artifact
steps are retained. The new schedule still needs measurement.
See benchmarks/results/m2-mariadb-create-* for timing and suite totals.

### 2026-12-16 MariaDB rule review

[CI 49686721799](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49686721799) passed all seven jobs on
e9aa43794134e477983f85eb2bfe48e806b3516d in 30 min 0 s.

[CI 49691540368](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49691540368) on 3fa12447c0e7957362cb579b77737400669c0f75 was pending at local freeze.

On base 3fa1244, incremental check took 3 s and 24 focused tests
took 27 s. The debug build took 32 s. The debug comparison took
15 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (538 passed, 5 ignored). One release build took 700 s.
The 6 affected suites took 244 s on that release, with 327 paired
cases, 20 Connect-Web calls and 72 Rust checks. Full CI pending.

The first comparison exposed a fingerprint mismatch. Hash the original
engine even when sharing the MySQL parser. Compared primary key and DML findings, issue comments, audits,
retained and superseded threads. Included a crash and restart on
MariaDB review metadata with a nested NULL predicate.
See benchmarks/results/m2-mariadb-review-* for timing and suite totals.

### 2026-12-16 MariaDB data migrations

[CI 49691540368](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49691540368) passed all seven jobs on
3fa12447c0e7957362cb579b77737400669c0f75 in 29 min 2 s.

[CI 49695948466](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49695948466) on 596f30d2a6c92edd1cee01261e1b088a0eaec181 was pending at local freeze.

On base 596f30d, incremental check took 4 s and 14 focused tests
took 45 s. The debug build took 45 s. The debug comparison took
154 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (539 passed, 5 ignored). One release build took 701 s.
The 5 affected suites took 418 s on that release, with 200 paired
cases, 36 Connect-Web calls and 20 Rust checks. Full CI pending.

Compared InnoDB balances, transfers, audit counts, webhook deliveries,
command logs and changelog history after duplicate keys, cancellation
under lock and timeouts. Restarted after interruption before commit,
after commit, between autocommit statements and after schema sync.
Compared revision skips, retries, reactivation, DDL and raw dumps.
See benchmarks/results/m2-mariadb-dml-* for timing and suite totals.

### 2026-12-16 MariaDB discovery and missing metadata

[CI 49695948466](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49695948466) passed all seven jobs on
596f30d2a6c92edd1cee01261e1b088a0eaec181 in 28 min 19 s.

[CI 49700122565](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49700122565) on c4ac43012576f382e37282fb924b84ae51ef1025 was pending at local freeze.

On base c4ac430, incremental check took 2 s and 2 focused tests
took 24 s. The debug build took 32 s. The debug comparison took
8 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (539 passed, 5 ignored). One release build took 703 s.
The 7 affected suites took 1062 s on that release, with 241 paired
cases, 52 Connect-Web calls and 68 Rust checks. Full CI pending.

Compared unsynced MariaDB reviews with single and mixed targets and
checked retained comments and audits. The real periodic scan runs on CI.
On 3fa1244, probes took 19 min 5 s and rollout took 16 min 9 s.
Move the refresh and logout checks with both artifacts to rollout.
The full run took 29 min 2 s compared with 30 min on e9aa437.
See benchmarks/results/m2-mariadb-periodic-* for timing and suite totals.

### 2026-12-16 MariaDB row archives

[CI 49700122565](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49700122565) passed all seven jobs on
c4ac43012576f382e37282fb924b84ae51ef1025 in 29 min 32 s.

[CI 49704520837](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49704520837) on 870021e61b32c3be8510d501e8314a8bbdb750ff was pending at local freeze.

On base 870021e, incremental check took 4 s and 20 focused tests
took 45 s. The debug build took 45 s. The debug comparison took
145 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (539 passed, 5 ignored). One release build took 702 s.
The 6 affected suites took 548 s on that release, with 256 paired
cases, 40 Connect-Web calls and 20 Rust checks. Full CI pending.

Compared missing archives, skip requests, keyed changes, rollback
previews and disposable restores. Included denial, cancellation during
archive copy and restart with an existing archive.
See benchmarks/results/m2-mariadb-archive-* for timing and suite totals.

### 2026-12-16 MariaDB generated columns

[CI 49704520837](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49704520837)
on 870021e failed the periodic scan with three of four schemas present.
The Rust log reported a refresh failure without identifying the target.
On this release, manual sync passed on all three engines. A separate
917 s run of the unchanged HA timing and assertions with added failure
diagnostics passed 14 cases and all four schemas. The original CI
failure remains unexplained.

Archive CI had not started at local freeze.

On base 99b413b, incremental check took 2 s and 29 focused tests
took 35 s. The debug build took 27 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (541 passed, 5 ignored). One release build took 700 s.
The 5 affected suites took 605 s on that release, with 325 paired
cases, 72 Connect-Web calls and 24 Rust checks. Full CI pending.

Compared stored and virtual expressions, dump replay, archive rows
and restored values. The pinned MariaDB driver is in the Omni module
selected by the Go source revision.
See benchmarks/results/m2-mariadb-generated-* for timing and suite totals.

### 2026-12-16 MariaDB timestamp defaults and invisible columns

The archive and generated column commits were integrated on 9340cca.

[CI 49712886001](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49712886001) on 9340cca43a1b163e8617f91af16d2e91b6de68e9 was pending at local freeze.

On base 9340cca, incremental check took 4 s and 30 focused tests
took 46 s. The debug build took 54 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (542 passed, 5 ignored). One release build took 701 s.
The 5 affected suites took 610 s on that release, with 325 paired
cases, 72 Connect-Web calls and 24 Rust checks. Full CI pending.

Compared synchronized temporal metadata, explicit nullability, automatic
updates and invisible columns. Replayed the dump and checked stored defaults
and the visible columns of a SELECT query.
See benchmarks/results/m2-mariadb-temporal-* for timing and suite totals.

### 2026-12-16 Periodic MariaDB runner version

[Run 49712886001](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49712886001)
identified the missing Rust target as scheduled-maria. HA downloaded
MariaDB 11.8.6 on Ubuntu 26.04. The catalog driver accepts 10.11.
Pin HA to Ubuntu 24.04 alongside catalog. The local 10.11.19 comparison
passed with all four schemas. The corrected CI run is pending.

### 2026-12-16 Redis database discovery

The periodic job now runs on the same image as catalog. The first Redis
debug comparison exposed the Go client name requirement after 4 s. The
first check, focused tests and debug build took 10, 53 and 60 s.

[CI 49717159881](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49717159881) on 73647b00aeb6e77221936a8a30955ac1ada8c11d was pending at local freeze.

On base 73647b0, the final incremental check took 9 s and 4 focused tests
took 50 s. The debug build took 57 s. The debug comparison took
7 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (544 passed, 5 ignored). One release build took 701 s.
The 6 affected suites took 219 s on that release, with 276 paired
cases, 64 Connect-Web calls and 21 Rust checks. Full CI pending.

Compared standalone previews, configuration and keyspace discovery,
project authorization, filtered sync and empty database schemas against
the pinned Go server. Local targets used Valkey 8.1.12. The CI job
uses the Ubuntu Redis packages.
See benchmarks/results/m2-redis-discovery-* for timing and suite totals.

### 2026-12-16 Redis connection lifecycle

[CI 49717159881](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49717159881) passed all seven jobs on
73647b00aeb6e77221936a8a30955ac1ada8c11d in 30 min 9 s.

Redis discovery and lifecycle share one CI run on the combined revision.

On base 7a742db, incremental check took 10 s and 5 focused tests
took 57 s. The debug build took 66 s. The debug comparison took
9 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (545 passed, 5 ignored). One release build took 709 s.
The 7 affected suites took 99 s on that release, with 258 paired
cases, 60 Connect-Web calls and 0 Rust checks. Full CI pending.

Compared creation, validation, authorization, ACL and password failures,
rollback, credential preservation, replacement, soft deletion and restore
and mutual TLS against Go using Valkey. Instance regression suites also exercise contention.
See benchmarks/results/m2-redis-lifecycle-* for timing and suite totals.

### 2026-12-16 Redis editor reads

Redis discovery and lifecycle were published together.

[CI 49721979534](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49721979534) on 4311e5fd96bfa043877cb944a45589a714499146 was pending at local freeze.

Two earlier debug iterations caught row count differences with zero and positive limits.
Go returns every MGET element, even for a positive SQL row limit. The first two
debug builds took 64 and 24 s. On base 4311e5f, the final incremental check took 9 s and 20 focused tests
took 44 s. The debug build took 35 s. The debug comparison took
10 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (546 passed, 5 ignored). One release build took 703 s.
The 5 affected suites took 160 s on that release, with 562 paired
cases, 120 Connect-Web calls and 42 Rust checks. Full CI pending.

Compared GET, STRLEN, MGET and EXISTS on numbered databases with Go.
Checked REST, Connect-Web, authorization, missing keys, history and audit.
Rust guards rejected writes and database switches before execution.
See benchmarks/results/m2-redis-editor-* for timing and suite totals.

### 2026-12-16 Migration task prerequisites

[CI 49721979534](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49721979534) passed all seven jobs on
4311e5fd96bfa043877cb944a45589a714499146 in 30 min 16 s.

[CI 49726387848](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49726387848) on 963a7c9b8da16e7ea6b96956306b3c0feeac3be2 was pending at local freeze.

On base 963a7c9, incremental check took 3 s and 49 focused tests
took 24 s. The debug build took 16 s. The debug comparison took
68 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (546 passed, 5 ignored). One release build took 705 s.
The 4 affected suites took 135 s on that release, with 104 paired
cases, 8 Connect-Web calls and 2 Rust checks. Full CI pending.

Compared prerequisite failures and cancellation for PostgreSQL, MySQL,
MariaDB and Redis. Restart checks covered stale owners, queued work and
terminal delivery. Redis fixture coverage ends before command execution.
See benchmarks/results/m2-task-prerequisites-* for timing and suite totals.

### 2026-12-16 Review metadata failures

[CI 49726387848](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49726387848) passed all seven jobs on
963a7c9b8da16e7ea6b96956306b3c0feeac3be2 in 28 min 12 s.

Task prerequisites and review metadata share a CI run on the combined revision.

On base 363e92a, incremental check took 2 s and 30 focused tests
took 37 s. The debug build took 16 s. The debug comparison took
21 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (546 passed, 5 ignored). One release build took 705 s.
The 6 affected suites took 163 s on that release, with 144 paired
cases, 44 Connect-Web calls and 54 Rust checks. Full CI pending.

Compared direct failures in PlanCheck and SQL Review V2, including open
threads, replacement generations and persisted error codes. Additional
Connect-Web calls cover missing schema and missing admin source.
See benchmarks/results/m2-review-metadata-* for timing and suite totals.

### 2026-12-16 Descriptor generator cache reuse

On 18f35ae the first run with -trimpath took 19.644 s and created three
cached generator executables totaling 48,509,717 bytes. A fresh directory
repeat took 0.659 s and created zero more generator executables. Both runs
matched the checked-in auth and metadata bytes and prior web descriptor
digest. Both rejected corrupt web cache entries.

The existing release binary and pinned Go server ran Logout in 8 s
(42 matches, 8 web calls) and AuthInfo in 17 s (79 of 80 matches, 16 web
calls). The unframed TLS abrupt-close difference is unchanged. See
benchmarks/results/m2-descriptor-space.json. Full CI pending.

Separate local XFS block sharing on older descriptor executables freed
30,531,112,960 bytes during the operation. Cache keys and file contents
were verified with SHA-256. Physical space savings depend on the host.

### 2026-12-16 GetTaskRun pilot on PostgreSQL 18.7

The authenticated GetTaskRun pilot above ran again on 46ffe30 with
PostgreSQL 18.7 and the same flags, pool defaults and measurement script.
The Rust binary was built for the review metadata milestone. No Rust
source, lockfile or descriptor changed before this run. Raw samples and
binary identities are in benchmarks/results/task-read-46ffe30-pg18.json.
The five alternating pairs returned identical responses with no failures
in 5,000 timed calls. These results describe one serial read on nine
synthetic attempts. The Rust backend still implements fewer features.

| Median across runs | Go | Rust | (Go − Rust) / Go |
| --- | ---: | ---: | ---: |
| requests_per_second | 690.57 | 751.57 | -8.83% |
| cpu_ms_per_request | 1.04 | 0.48 | 53.85% |
| idle_pss_kib | 340,710.00 | 22,976.00 | 93.26% |
| median_pss_kib | 375,419.00 | 28,232.00 | 92.48% |
| sampled_peak_pss_kib | 392,274.00 | 28,268.00 | 92.79% |
| idle_rss_kib | 342,356.00 | 25,080.00 | 92.67% |
| median_rss_kib | 376,982.00 | 30,216.00 | 91.98% |
| sampled_peak_rss_kib | 393,884.00 | 30,252.00 | 92.32% |
| p50_us | 1,324.00 | 1,288.00 | 2.72% |
| p95_us | 1,613.00 | 1,490.00 | 7.63% |
| p99_us | 1,774.00 | 1,672.00 | 5.75% |

The negative throughput delta means Rust served more requests per second.

### 2026-12-16 Rollout capability errors

[CI 49730346149](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49730346149) on 18f35ae29fcadf2cad78480b69288f35b14f6d61 was pending at local freeze.

Descriptor and pilot CI had not started at local freeze.

On base c39da62, incremental check took 2 s and 63 focused tests
took 40 s. The debug build took 43 s. The debug comparison took
24 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (546 passed, 5 ignored). One release build took 705 s.
The 4 affected suites took 45 s on that release, with 160 paired
cases, 24 Connect-Web calls and 4 Rust checks. Full CI pending.

Compared unsupported engine responses for rollback preview, invalid backup
references and session monitoring. Checked response ordering, REST, Connect
and audit counts. Restore generation on additional engines remains open.
See benchmarks/results/m2-rollout-capabilities-* for timing and suite totals.

### 2026-12-16 Submitted plan edits

[CI 49730346149](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49730346149) passed all seven jobs on
18f35ae29fcadf2cad78480b69288f35b14f6d61 in 29 min 39 s.
The descriptor changes, PostgreSQL pilot and rollout errors are grouped for CI.
[CI 49734679767](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49734679767) on eca4ef731cbaa535cf4c9d7fd3006b4f0f3917a3 was pending at local freeze.

On base eca4ef7, incremental check took 3 s and 37 focused tests
took 31 s. The debug build took 35 s. The debug comparison took
150 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (546 passed, 5 ignored). One release build took 703 s.
The 14 affected suites took 263 s on that release, with 571 paired
cases, 136 Connect-Web calls and 58 Rust checks. Full CI pending.

Compared existing ROLE_GRANT and ACCESS_GRANT links on changed, unchanged
and reordered specs. Checked issue labels, approval generation, comments,
audit and the race with rollout creation. Compared role requests through
direct creation, allowMissing, REST and binary and JSON Connect-Web.
The first debug comparison found WARNING on an allowMissing license
denial. Matched Go's INFO while keeping WARNING for missing IAM permission.
Rechecked issue creation and grants, including failed approval writes,
allocation rollback and concurrent inserts. Checked entitlement, cap, recipient, policy mutation,
comments and pending approval. Licensed cases used the pinned Go test key
overlay and Rust loopback workspace test executable. Other cases used the
regular binaries. General CEL error text and external notifications remain partial.
See benchmarks/results/m2-submitted-plans-* for timing and suite totals.

### 2026-12-16 MySQL and MariaDB TLS

[CI 49734679767](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49734679767) passed all seven jobs on
eca4ef731cbaa535cf4c9d7fd3006b4f0f3917a3 in 29 min 2 s.

[CI 49739113989](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49739113989) on 38c68e29c34c3d16d35e462730dc7a331d55d1ef was pending at local freeze.

On base 38c68e2, incremental check took 21 s and 67 focused tests
took 107 s. The debug build took 104 s. The debug comparison took
26 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (547 passed, 5 ignored). One release build took 729 s.
The 4 affected suites took 74 s on that release, with 268 paired
cases, 56 Connect-Web calls and 17 Rust checks. Full CI pending.

Verified a private CA and mutual TLS with disposable loopback servers,
database discovery, login, query history, audit and Connect-Web. Negative
validation checks compare redaction, status and connection categories.
Driver-specific connection diagnostics vary. Web and Rust check totals
exclude the MariaDB schema-only run, whose summary reports paired cases only.
After verification, 25 obsolete debug executables (10.06 GiB in allocated
blocks) were retired after checking replacement fingerprints and open files.
The working Cargo target and dependency caches remain in use. The local MySQL editor and
MariaDB schema scopes exclude the worker suites covered by CI.
See benchmarks/results/m2-mysql-tls-* for timing and suite totals.

### 2026-12-16 Worker recovery with mutual TLS

Reused the Rust release and pinned Go binaries from 066961f.
The only executable changes were to the Python verifiers. Both
verify_mysql_preview.py and verify_mariadb_preview.py ran with --dml-only.
The 48 paired cases took 316 s. After two plaintext restart cases,
each worker loaded a fresh client identity for a target requiring X509.
Compared interruption after the autocommit debit and after schema sync,
including task history, remaining rows and release retry.
The first MySQL run lacked PROCESS on the synthetic worker. Go logged
error 1227 on INNODB_TABLES after successful DDL. The comparison stopped
before examining Rust. The passing fixture uses PROCESS like the original
worker. Behavior without that privilege still needs a paired test.
See benchmarks/results/m2-mysql-worker-tls.json. Full CI pending.

### 2026-12-16 InnoDB release columns

[CI 49739113989](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49739113989) passed all seven jobs on
38c68e29c34c3d16d35e462730dc7a331d55d1ef in 33 min 5 s.

[CI 49744256230](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49744256230) on 7de34d683f0b4ed642bf1eb5c8c2df42da173047 was pending at local freeze.

On base 7de34d6, incremental check took 10 s and 81 focused tests
took 55 s. The debug build took 64 s. The debug comparison took
53 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (549 passed, 5 ignored). One release build took 705 s.
The 9 affected suites took 631 s on that release, with 374 paired
cases, 20 Connect-Web calls and 24 Rust checks. Full CI pending.

Compared the order of CREATE, ALTER, inserts in a different column
order, defaults, failed revisions and retry. The MySQL and MariaDB runs
used --dml-only. MySQL additionally compared a denied baseline,
a committed ALTER with an inaccessible InnoDB catalog and a successful
migration after restarting with PROCESS. Checked GetTaskRunLog, persisted task logs, audit,
delivery, managed columns and missing history links. Review findings include the corresponding multi-column
CREATE and INSERT on both engines. General DDL remains incomplete.
See benchmarks/results/m2-mysql-release-columns-* for timing and suite totals.

### 2026-12-16 Column removal and primary keys

[CI 49744256230](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49744256230) on 7de34d683f0b4ed642bf1eb5c8c2df42da173047 was pending at local freeze.

The InnoDB work on f159aec and these changes share the next integration run. No standalone CI was run on f159aec.

On base f159aec, incremental check took 3 s and 31 focused tests
took 40 s. The debug build took 48 s. The debug comparison took
19 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (550 passed, 5 ignored). One release build took 706 s.
The 7 affected suites took 244 s on that release, with 382 paired
cases, 36 Connect-Web calls and 72 Rust checks. [CI on 07f2e71](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49749563999) passed all seven jobs in 0:31:06.

Compared single and composite keys, a different key on a second target,
reordered targets, ordered CI sampling and policy changes. Checked retained and superseded
threads, comment payloads, audit and review completion on isolated stores.
An open key finding held automatic rollout until the replacement sheet
restored a primary key under a new approval input version.
Coverage is bounded to one DROP COLUMN and an optional PostgreSQL replacement key on simple tables.
See benchmarks/results/m2-review-drop-column-* for timing and suite totals.

### 2026-12-16 Rollout holds and writer contention

[CI 49744256230](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49744256230) passed all seven jobs on
7de34d683f0b4ed642bf1eb5c8c2df42da173047 in 33 min 4 s.

[CI 49749563999](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49749563999) on 07f2e71a3c50ddaf90db467d0911ca552490a9a7 was pending at local freeze.

On base 07f2e71, incremental check took 9 s and 81 focused tests
took 61 s. The debug build took 68 s. The debug comparison took
40 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (550 passed, 5 ignored). One release build took 707 s.
The 7 affected suites took 369 s on that release, with 411 paired
cases, 28 Connect-Web calls and 73 Rust checks. [CI on 4cead65](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49754945905) passed all seven jobs in 0:31:50.

Compared open threads, resolution, review retries, rollback and manual
rollout preconditions. The Rust contention test kept one writer locked
on an already blocked plan while the remaining queue progressed. A thread
introduced during target resolution still prevents a commit.
See benchmarks/results/m2-rollout-thread-hold-* for timing and suite totals.

### 2026-12-16 Redis collections

[CI 49749563999](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49749563999) passed all seven jobs on
07f2e71a3c50ddaf90db467d0911ca552490a9a7 in 31 min 6 s.

[CI 49754945905](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49754945905) on 4cead6534ef73b49c10e2bfec092742d49ce93f4 was pending at local freeze.

On base 4cead65, incremental check took 16 s and 16 focused tests
took 80 s. The debug build took 85 s. The debug comparison took
10 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (551 passed, 5 ignored). One release build took 705 s.
The 3 affected suites took 119 s on that release, with 402 paired
cases, 96 Connect-Web calls and 29 Rust checks. [CI on 6fb3751](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49760646795) passed all seven jobs in 0:34:14.

The first debug fixture expected a database that had not been synchronized.
Explicit SyncInstance exposed a missing default workspace project. Seeding
that project fixed the isolated fixture. The successful 10 s comparison
reused both binaries. It followed two failed fixture attempts.
Compared the pinned Go Redis driver and Rust against standalone Valkey.
Checked hashes, lists, sets and sorted sets, wrong types, command ordering,
audit, history, authentication, mutual TLS and Connect-Web. Other Redis
topologies, arbitrary binary values and unbounded scans remain outside
this comparison.
See benchmarks/results/m2-redis-collections-* for timing and suite totals.

### 2026-12-16 Redis SQL Editor downloads

[CI 49754945905](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49754945905) on 4cead6534ef73b49c10e2bfec092742d49ce93f4 was pending at local freeze.

The Redis collections commit ba5ebb5 and this export change share one pending CI run at the integration tip.

On base ba5ebb5, incremental check took 10 s and 17 focused tests
took 63 s. The debug build took 63 s. The debug comparison took
11 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (552 passed, 5 ignored). One release build took 714 s.
The 5 affected suites took 166 s on that release, with 633 paired
cases, 140 Connect-Web calls and 47 Rust checks. [CI on 6fb3751](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49760646795) passed all seven jobs in 0:34:14.

The first debug run reached the post-denial value check with a write-only
seed account. Added GET to that disposable seed account and reused both
debug binaries. Application permissions were unchanged.

Compared archive paths, statements, CSV and JSON contents and XLSX cells
against Go. Covered database selection, read-only grants, export grants,
revocation, changed targets and fields, error ordering, history and audit.
Connect-Web decoded archives in both transport modes. Binary data, cluster
routing and unrestricted command execution remain out of scope.
See benchmarks/results/m2-redis-export-* for timing and suite totals.

### 2026-12-16 MariaDB DDL review

[CI 49754945905](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49754945905) passed all seven jobs on
4cead6534ef73b49c10e2bfec092742d49ce93f4 in 31 min 50 s.

[CI 49760646795](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49760646795) passed all seven jobs on
6fb37513bf0a1982636964b3c153a4daa05d02cc in 34 min 14 s.

On base 6fb3751, incremental check took 2 s and 32 focused tests
took 29 s. The debug build took 26 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (553 passed, 5 ignored). One release build took 708 s.
The 7 affected suites took 242 s on that release, with 392 paired
cases, 36 Connect-Web calls and 73 Rust checks. [CI on d5a0fae](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49767269257) passed all seven jobs in 0:33:11.

The first debug comparison exposed a missed implicit key loss on MariaDB.
The pinned reviewer has a separate schema-aware column rule. The corrected
comparison covers single-column and composite keys.
Compared explicit and implicit key changes, object removal, renames,
truncation, repeated reviews, key restoration and policy changes on
synchronized synthetic catalog rows. Compared review events, comment
identity, thread status, audit and API responses. These checks exercise
review decisions without applying DDL to a managed database.
See benchmarks/results/m2-mariadb-review-ddl-* for timing and suite totals.

### 2026-12-16 Missing admin connections in task runs

[CI 49760646795](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49760646795) passed all seven jobs on
6fb37513bf0a1982636964b3c153a4daa05d02cc in 34 min 14 s.

[CI 49767269257](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49767269257) on d5a0fae5cadd793e664b7ff60c0967af50a62f63 was pending at local freeze.

On base d5a0fae, incremental check took 3 s and 50 focused tests
took 44 s. The debug build took 15 s. The debug comparison took
72 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (553 passed, 5 ignored). One release build took 706 s.
The 4 affected suites took 140 s on that release, with 106 paired
cases, 8 Connect-Web calls and 2 Rust checks. [CI on bb70b9d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49774576953) passed all seven jobs in 0:31:15.

Compared PostgreSQL, MySQL, MariaDB and Redis tasks with absent and
read-only sources against Go. Checked backup logging, cancellation,
webhook delivery and stale ownership on Redis restart. The synthetic
read-only endpoints are never intended to receive a command.
See benchmarks/results/m2-task-admin-source-* for timing and suite totals.

### 2026-12-16 Task release input validation

[CI 49767269257](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49767269257) passed all seven jobs on
d5a0fae5cadd793e664b7ff60c0967af50a62f63 in 33 min 11 s.

The admin source commit 6012d95 and this change share one pending CI run at the integration tip.

On base 6012d95, incremental check took 3 s and 50 focused tests
took 21 s. The debug build took 15 s. The debug comparison took
77 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (553 passed, 5 ignored). One release build took 706 s.
The 5 affected suites took 181 s on that release, with 125 paired
cases, 8 Connect-Web calls and 2 Rust checks. [CI on bb70b9d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49774576953) passed all seven jobs in 0:31:15.

The initial fixture populated both Task.source alternatives. Go rejected
the payload before scheduling. The corrected fixture supplies only the
release and the Rust prerequisite worker skips conflicting inputs.
Nine PostgreSQL attempts cover malformed names, duplicate active releases,
unspecified type, declarative cardinality, missing sheet and missing admin.
Compared stored errors, owner, start, file events, deliveries, history and
audit. The versioned migration regression exercises valid releases.
See benchmarks/results/m2-task-release-validation-* for timing and suite totals.

### 2026-12-16 Additive declarative PostgreSQL releases


[CI 49774576953](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49774576953) passed all seven jobs on
bb70b9dedaa1b248a92fb29532614db18117eb78 in 31 min 15 s.

On base bb70b9d, incremental check took 2 s and 51 focused tests
took 8 s. The debug build took 15 s. The debug comparison took
10 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (554 passed, 5 ignored). One release build took 708 s.
The 12 affected suites took 478 s on that release, with 255 paired
cases, 24 Connect-Web calls and 12 Rust checks. [CI on 759439b](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49780501177) passed all seven jobs in 0:32:07.

The affected wall time includes a queued Go probe for the next baseline
scenario sharing the build lock before task_versioned ran.
The initial fixture exposed a catalog reader restriction on the default
public schema comment. The reader now distinguishes an absent comment
from the standard text and conditionally emits the dump statement.
The next run exposed a JSON versus JSONB comparison in the claim. The
worker now checks the exact stored schema text again before claim.
Creation then matched, but the no-op run exposed table size statistics.
The diff now ignores row count and storage sizes while comparing structure.
Compared denied scheduling, creation, no change, failed NOT NULL addition
on existing data and a nullable correction. Checked generated commands,
GetTaskRunLog, stored history, release pointer, revision absence, audit,
webhook delivery and managed rows on isolated PostgreSQL databases.
The fixture clears the default public schema comment on both targets.
Declarative changes involving comments remain outside this subset.
See benchmarks/results/m2-declarative-postgres-* for timing and suite totals.

### 2026-12-16 PostgreSQL declarative baseline and transaction boundaries


[CI 49780501177](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49780501177) on 759439bbac02c656ef79be0c4dc8ebe9d0b3d9c8 was pending at local freeze.

On base 759439b, incremental check took 4 s and 52 focused tests
took 42 s. The debug build took 39 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (555 passed, 5 ignored). One release build took 710 s.
The 9 affected suites took 318 s on that release, with 202 paired
cases, 8 Connect-Web calls and 2 Rust checks. [CI on 83dc4ec](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49787643341) passed all seven jobs in 0:27:36.

Compared a fresh PostgreSQL target and an existing baseline. Checked
denial, first sync, snapshot and dump, the standard schema comment,
ordered command logs, no change, rollback, correction and cancellation
while waiting on a table lock. A failed second column addition leaves
the first addition unapplied. Verified the managed row, revision absence,
last successful release, history, audit and delivery state.
See benchmarks/results/m2-declarative-baseline-* for timing and suite totals.

### 2026-12-16 Shared PostgreSQL SDL previews and execution


[CI 49780501177](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49780501177) passed all seven jobs on
759439bbac02c656ef79be0c4dc8ebe9d0b3d9c8 in 32 min 7 s.

On base 75b808b, incremental check took 3 s and 60 focused tests
took 48 s. The debug build took 56 s. The debug comparison took
29 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (556 passed, 5 ignored). One release build took 707 s.
The 8 affected suites took 229 s on that release, with 186 paired
cases, 40 Connect-Web calls and 9 Rust checks. [CI on 83dc4ec](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49787643341) passed all seven jobs in 0:27:36.

Grouped with 75b808b for one integrated CI run.
Compared DiffSchema on synchronized metadata through Connect, REST
and binary and JSON Connect-Web. Applied previews inside rolled-back
PostgreSQL transactions. Compared task previews to the concatenated
command log on no change, failure and correction with a varchar alias.
Checked cancellation, denial, rollback, managed data and history.

CI 49774576953 took 31 min 15 s. Catalog took 21 min 11 s, rollout
19 min 54 s, identity 16 min 25 s and HA 16 min 28 s. Moved session and
principal checks to identity and baseline and DDL checks to HA. Parsed
workflow steps match as a multiset, with the same jobs and dependencies.
Timing on the updated workflow remains pending.
See benchmarks/results/m2-sdl-preview-* for timing and suite totals.

### 2026-12-16 ReviewRun and task handling for PostgreSQL schema comment previews


[CI 49787643341](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49787643341) on 83dc4ec99bbf53b925c696bdc74cb12583772270 was pending at local freeze.

On base 83dc4ec, incremental check took 3 s and 82 focused tests
took 39 s. The debug build took 35 s. The debug comparison took
37 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (558 passed, 5 ignored). One release build took 707 s.
The 9 affected suites took 390 s on that release, with 390 paired
cases, 20 Connect-Web calls and 75 Rust checks. [CI on 93faa5c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49794858359) passed all seven jobs in 0:30:59.

Compared creation, repeated review, correction and a standalone
comment reset. Checked review comment identity, completion counts,
thread states, audit and the list RPC. Scheduled DiffSchema output
as a regular sheet. Checked exact command ranges, managed comment,
schema projection, dump, changelog and a subsequent typed edit.
See benchmarks/results/m2-preview-review-* for timing and suite totals.

### 2026-12-16 ReviewRun grouping by database engine


[CI 49787643341](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49787643341) passed all seven jobs on
83dc4ec99bbf53b925c696bdc74cb12583772270 in 27 min 36 s.

On base 28ddbc1, incremental check took 3 s and 27 focused tests
took 40 s. The debug build took 47 s. The debug comparison took
7 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (559 passed, 5 ignored). One release build took 706 s.
The 6 affected suites took 253 s on that release, with 377 paired
cases, 20 Connect-Web calls and 73 Rust checks. [CI on 93faa5c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49794858359) passed all seven jobs in 0:30:59.

Grouped with 28ddbc1 for full CI. The redistributed CI on 83dc4ec
finished 4 min 31 s sooner than on 759439b. This is a single observation
across revisions. The longest differential job was HA at 18 min 10 s.

Compared MySQL and MariaDB targets on the same sheet, including
reversed and interleaved targets, sampling, missing WHERE, NULL comparisons,
primary key findings and corrections. Checked completion payloads, comment
identity, thread states, audit and list responses.
See benchmarks/results/m2-mixed-review-* for timing and suite totals.

### 2026-12-16 Independent multi-spec ReviewRun claims


[CI 49794858359](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49794858359) on 93faa5ca3c33ec3e13e6718983c861e87b68d000 was pending at local freeze.

On base 93faa5c, incremental check took 3 s and 27 focused tests
took 8 s. The debug build took 45 s. The debug comparison took
8 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (559 passed, 5 ignored). One release build took 708 s.
The 6 affected suites took 253 s on that release, with 384 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on 455cac1](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49802263751) passed all seven jobs in 0:34:18.

The full verifier initially counted later corrections on other issues as
attempts on issue 302. Kept its cases together before those corrections
and retried the affected suite on the same verified release binary.
Compared PostgreSQL, MySQL and MariaDB changes in the same plan,
including reversed ordering, shared sheet content, partial fixes and
final corrections. Checked finding identity, counts, audit and comments.
Rust restart fixtures also leave missing sheets, duplicate specification
identifiers and overlapping targets unclaimed.
See benchmarks/results/m2-multi-spec-review-* for timing and suite totals.

### 2026-12-16 ReviewRun eligibility and shared DML targets


[CI 49794858359](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49794858359) passed all seven jobs on
93faa5ca3c33ec3e13e6718983c861e87b68d000 in 30 min 59 s.

On base 02cef80, incremental check took 3 s and 28 focused tests
took 11 s. The debug build took 10 s. The debug comparison took
11 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (560 passed, 5 ignored). One release build took 713 s.
The 6 affected suites took 254 s on that release, with 396 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on 455cac1](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49802263751) passed all seven jobs in 0:34:18.

Grouped with 02cef80 for CI. The mixed creation and release fixture initially remained AVAILABLE.
Qualified the JSON column in the per-plan spec count to avoid binding
the outer spec entry, then reran the targeted checks.
Compared overlapping PostgreSQL changes with identical sheet text,
specification reordering, corrections, release and database creation
entries, Redis and ClickHouse targets, sample boundaries and thread
supersession. The restart guard uses an overlapping DDL specification
to check deferral when the schema cannot be assumed.
See benchmarks/results/m2-review-targets-* for timing and suite totals.

### 2026-12-16 PostgreSQL default review policy resolution


[CI 49802263751](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49802263751) on 455cac1246e1eb7e46a08c205ee26d559101f1dc was pending at local freeze.

On base 455cac1, incremental check took 3 s and 29 focused tests
took 39 s. The debug build took 40 s. The debug comparison took
7 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (561 passed, 5 ignored). One release build took 707 s.
The 6 affected suites took 250 s on that release, with 403 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on e5a7c0f](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49809970843) passed all seven jobs in 0:30:48.

Compared default policy, repeated findings, an inline primary key
correction, inherited workspace rules, a syntax-disabled override and
restored inheritance. Checked completion counts, statement anchors,
thread states, audit and the issue comment API.
See benchmarks/results/m2-default-review-* for timing and suite totals.

### 2026-12-16 PostgreSQL writes under default review rules


[CI 49802263751](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49802263751) passed all seven jobs on
455cac1246e1eb7e46a08c205ee26d559101f1dc in 34 min 18 s.

On base 47de99a, incremental check took 3 s and 30 focused tests
took 40 s. The debug build took 48 s. The debug comparison took
7 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (562 passed, 5 ignored). One release build took 706 s.
The 6 affected suites took 271 s on that release, with 417 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on e5a7c0f](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49809970843) passed all seven jobs in 0:30:48.

Grouped with 47de99a for CI. Compared missing WHERE and NULL comparison findings, mixed writes,
partial correction, repeated findings, project rules and recovery after
a review interruption. Checked thread identity, supersession, completion
counts, audit and API reads. The first automatic rollout check observed DONE before the
issue update comment was inserted. The verifier now waits for that event and compares
the entire history. Only that suite was retried with unchanged binary hashes. Timings
include the passing attempt.
See benchmarks/results/m2-default-review-writes-* for timing and suite totals.

### 2026-12-16 PostgreSQL metadata TLS and mutual TLS


[CI 49809970843](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49809970843) passed all seven jobs on
e5a7c0f2dd3d50dccfb4f439e2e3b622bc4dbe4c in 30 min 48 s.

On base e5a7c0f, incremental check took 15 s and 76 focused tests
took 77 s. The debug build took 85 s. The debug comparison took
60 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (565 passed, 5 ignored). One release build took 729 s.
The 10 affected suites took 496 s on that release, with 383 paired
cases, 64 Connect-Web calls and 81 Rust checks. [CI on 0690989](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49817035039) passed all seven jobs in 0:30:13.

Compared fresh startup, signup, workspace IAM, audit and login after restart on
isolated hostssl databases against pinned Go. Checked pg_stat_ssl on live
sessions, terminated the Rust LISTEN session and verified encrypted resubscription.
Wrong server name, untrusted CA and missing client credentials must fail before migration.
The executor also recovered a precommit crash on mutual TLS metadata, retaining the
original managed row and marking the abandoned attempt failed. A blocked refresh
request timed out under mutual TLS and released its query without spending the token.
During rotation a failed credential probe left login available. A login under a table
lock survived the new pool installation, and the new credentials worked on restart.
These timings cover the final iteration. Earlier debug passes on TLS and cancellation
preceded the integrated credential rotation check.
See benchmarks/results/m2-metadata-tls-* for timing and suite totals.

### 2026-12-16 Typed PostgreSQL write reviews


[CI 49817035039](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49817035039) on 069098927e2255024bbb8cab53f45c5fc025a8f5 was pending at local freeze.

On base 0690989, incremental check took 2 s and 31 focused tests
took 29 s. The debug build took 34 s. The debug comparison took
11 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (566 passed, 5 ignored). One release build took 723 s.
The 6 affected suites took 274 s on that release, with 431 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on 86a63bb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49823782041) passed all seven jobs in 0:28:25.

Compared text with an escaped quote, a boolean update, NULL equality and
mixed-table corrections, arithmetic and concatenation under the default review policy. Matched persisted
review comments, open threads, identity retention and supersession against Go.

Run 49802263751 took 1266 s for identity, 1196 s for rollout, 1010 s for
catalog and 966 s for probes. Shifted metadata startup and instance sync
to catalog and PostgreSQL task recovery to probes. Compared all workflow
run commands as a multiset. All 173 verifier invocations remain. The
effect on total duration requires measurement on the new CI revision.
See benchmarks/results/m2-review-typed-writes-* for timing and suite totals.

### 2026-12-16 PostgreSQL defaults and unique conflicts


[CI 49823782041](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49823782041) on 86a63bb85110189d0e22c26e31941467ba103f82 was pending at local freeze.

On base 86a63bb, incremental check took 3 s and 46 focused tests
took 35 s. The debug build took 40 s. The debug comparison took
38 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (567 passed, 5 ignored). One release build took 723 s.
The 9 affected suites took 367 s on that release, with 215 paired
cases, 8 Connect-Web calls and 10 Rust checks. [CI on 2256bd9](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49830982530) passed all seven jobs in 0:31:38.

Compared committed rows, affected counts, task attempts, prior backup events,
rollback after a duplicate key, changelog and webhook records with pinned Go.
Held an uncommitted unique key on both target servers, confirmed the executor
waited and verified the competing insert retained its original values.
See benchmarks/results/m2-task-inserts-* for timing and suite totals.

### 2026-12-16 Full policy MySQL and MariaDB writes


[CI 49823782041](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49823782041) passed all seven jobs on
86a63bb85110189d0e22c26e31941467ba103f82 in 28 min 25 s.

On base 8105cd8, incremental check took 3 s and 32 focused tests
took 6 s. The debug build took 13 s. The debug comparison took
9 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (568 passed, 5 ignored). One release build took 725 s.
The 6 affected suites took 276 s on that release, with 445 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on 2256bd9](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49830982530) passed all seven jobs in 0:31:38.

Grouped with 8105cd8 for CI. On 86a63bb the five differential jobs took 15 min 19 s
to 18 min 29 s. The total of 28 min 25 s was 108 s shorter than 0690989.
Runner variability and different inputs prevent attribution to scheduling alone.

The first debug run stayed AVAILABLE because schema selection required the PostgreSQL
public qualifier. Expanded the DML schema lookup and retained the bounded per-engine
reference checks. Compared missing WHERE, ordinary and null-safe comparisons, posted and retained
findings and corrections on each engine and a shared sheet across both engines.
See benchmarks/results/m2-review-mysql-writes-* for timing and suite totals.

### 2026-12-16 Structured PostgreSQL editor values


[CI 49830982530](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49830982530) passed all seven jobs on
2256bd996dd6f39e43b29e239134a628ad339590 in 31 min 38 s.

On base 2256bd9, incremental check took 4 s and 18 focused tests
took 51 s. The debug build took 54 s. The debug comparison took
11 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (569 passed, 5 ignored). One release build took 729 s.
The 5 affected suites took 1213 s on that release, with 507 paired
cases, 132 Connect-Web calls and 43 Rust checks. This elapsed time
includes approximately 1036 s from dispatch to lock acquisition for 4 suites
observed at one-second intervals. [CI on cc44584](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49838938474) passed all seven jobs in 0:29:46.

Compared structured projections, REST limits, binary and JSON Connect-Web,
query history, audit redaction and exact access grants. Compared CSV, JSON, SQL
and XLSX exports against pinned Go. The MySQL comparison covers the editor only.
See benchmarks/results/m2-editor-json-network-* for timing and suite totals.

### 2026-12-16 Binary data and zoned timestamps in the PostgreSQL editor


[CI 49838938474](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49838938474) passed all seven jobs on
cc445842253a8ab1f7122c430b8aac23209b4193 in 29 min 46 s.

On base cc44584, incremental check took 18 s and 21 focused tests
took 169 s. The debug build took 107 s. The debug comparison took
15 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (572 passed, 5 ignored). One release build took 729 s.
The 6 affected suites took 159 s on that release, with 598 paired
cases, 156 Connect-Web calls and 55 Rust checks. [CI on 76fa502](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49846325104) passed all seven jobs in 0:35:25.

Compared BYTEA, BIT, VARBIT and TIMESTAMPTZ, REST limits, binary and JSON Connect-Web,
query history, audit redaction and exact access grants. Compared CSV, JSON, SQL
and XLSX exports against pinned Go. Replayed the binary SQL export in a temporary
table and rolled back. Checked both sides of the New York DST fallback.
The MySQL comparison covers the editor only. The first incremental check
found a scalar conversion type error, fixed before the timed successful run.
Focused tests include about 68 seconds waiting for the shared build lock.
See benchmarks/results/m2-editor-binary-* for timing and suite totals.

### 2026-12-16 MySQL and MariaDB column defaults in migration sheets


[CI 49846325104](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49846325104) on 76fa502e380ba22f305ea0f7c107c506b0cc5316 was pending at local freeze.

On base 76fa502, incremental check took 4 s and 88 focused tests
took 44 s. The debug build took 44 s. The debug comparison took
39 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (573 passed, 5 ignored). One release build took 726 s.
The 8 affected suites took 854 s on that release, with 572 paired
cases, 24 Connect-Web calls and 29 Rust checks. [CI on b21e231](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49854355036) passed all seven jobs in 0:33:26.

Compared review findings, rollback preview, prior backup, lock contention,
cancellation, restart and release retry with pinned Go on isolated targets.
Both preview verifiers ran separately with --backup-only and --dml-only.
Key-only rows inherit both non-key defaults. A duplicate primary key fails the multirow insert. A defaulted update
changes the row and the rollback script reproduces its original values.
See benchmarks/results/m2-mysql-task-defaults-* for timing and suite totals.

### 2026-12-17 MySQL and MariaDB primary key ranges


[CI 49854355036](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49854355036) on b21e231f65d7a441e526bdf0af0037e82bad059e was pending at local freeze.

On base b21e231, incremental check took 4 s and 89 focused tests
took 50 s. The debug build took 55 s. The debug comparison took
37 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (574 passed, 5 ignored). One release build took 729 s.
The 8 affected suites took 875 s on that release, with 582 paired
cases, 24 Connect-Web calls and 29 Rust checks. [CI on 4e0ded4](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49863886777) passed all seven jobs in 0:31:32.

Compared overlapping updates, sparse deletes, rollback previews and replay
in a rolled back transaction. Compared blocked backup cancellation and
interrupted transactions with pinned Go. Both preview verifiers ran separately
with --backup-only and --dml-only.
See benchmarks/results/m2-mysql-key-ranges-* for timing and suite totals.

### 2026-12-17 Compound filters under full review policies


Prior grouped CI pending.

On base bc1eb71, incremental check took 3 s and 33 focused tests
took 41 s. The debug build took 44 s. The debug comparison took
16 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (575 passed, 5 ignored). One release build took 723 s.
The 6 affected suites took 273 s on that release, with 469 paired
cases, 20 Connect-Web calls and 88 Rust checks. [CI on 4e0ded4](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49863886777) passed all seven jobs in 0:31:32.

Compared full-policy PostgreSQL and shared MySQL and MariaDB reviews for
integer intervals, lists, quoted connectors, and corrections from ordinary
NULL comparisons to IS NULL or MySQL null-safe equality. Checked finding
locations and counts, unchanged findings and superseded threads.
See benchmarks/results/m2-review-filters-* for timing and suite totals.

### 2026-12-17 MySQL and MariaDB binary projections


[CI 49863886777](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49863886777) on 4e0ded4140f92ccabecdc82258760aaec168f401 was pending at local freeze.

On base 4e0ded4, incremental check took 3 s and 22 focused tests
took 44 s. The debug build took 47 s. The debug comparison took
55 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (576 passed, 5 ignored). One release build took 733 s.
The 7 affected suites took 179 s on that release, with 719 paired
cases, 204 Connect-Web calls and 78 Rust checks. [CI on 7cae9bb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49872205904) passed all seven jobs in 0:32:33.

Compared binary literals, fixed widths, padding, nulls, empty values,
non-UTF-8 bytes, history, audit, REST, Connect-Web and all four export formats.
The first check revealed an ambiguous SQL export error type. The timed run
followed an explicit ConnectError annotation. The MySQL verifier ran with --editor-only and MariaDB with --schema-only.
See benchmarks/results/m2-mysql-binary-* for timing and suite totals.

### 2026-12-17 SQL editor timestamp precision


Prior grouped CI pending.

On base 54f31b2, incremental check took 4 s and 23 focused tests
took 44 s. The debug build took 47 s. The debug comparison took
70 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (577 passed, 5 ignored). One release build took 730 s.
The 7 affected suites took 183 s on that release, with 751 paired
cases, 204 Connect-Web calls and 82 Rust checks. [CI on 7cae9bb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49872205904) passed all seven jobs in 0:32:33.

Compared explicit precision, omitted fractional seconds, NULL, mixed UNION
scales, rounding across a DST transition, audit, history, REST, Connect-Web
and CSV, JSON, SQL and XLSX output on isolated targets. MySQL ran with
--editor-only and MariaDB with --schema-only.
See benchmarks/results/m2-editor-precision-* for timing and suite totals.

### 2026-12-17 PostgreSQL task conflict updates


[CI 49872205904](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49872205904) on 7cae9bb635c75f17de5ead5c008c3b604522f7cc was pending at local freeze.

On base 7cae9bb, incremental check took 3 s and 83 focused tests
took 45 s. The debug build took 52 s. The debug comparison took
108 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (579 passed, 5 ignored). One release build took 724 s.
The 15 affected suites took 667 s on that release, with 696 paired
cases, 28 Connect-Web calls and 99 Rust checks. [CI on 5ab657d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49879132780) passed all seven jobs in 0:31:44.

The first check caught a missing flag on generated schema changes. The
recorded run includes the corrected initializer. The review fixture needed a
JSONB cast on db_schema.metadata. Only that debug verifier was retried.
Compared ReviewRun thread creation, retention and supersession alongside
insert and update branches, unique waits, named constraints,
persisted backup skips and rollback of a failed sheet. A Rust guard checks
that an upsert requesting backup remains unclaimed. Versioned migrations
exercise authorization, blocked cancellation after a write, crash, revision
reconciliation, logs, audit, history and webhook delivery.
See benchmarks/results/m2-task-upserts-* for timing and suite totals.

### 2026-12-17 PostgreSQL SQL editor pilot

The SQL editor pilot ran for 58 s on Rust b4c4c94b8a355ac117f78920f928eba21ea9623d and
Go 746a8d401e9ecce10deec8e0069efe67660cef11. It reused the same release
binaries as the task and review differentials. Go 1.27.5 used -w -s and
rustc 1.100.1 (20ddd0171 2026-11-25) used cargo build --locked --release --bins --examples.
PostgreSQL 18.7 hosted synthetic metadata and isolated targets.
The raw file records host details, binary hashes, database sizes, the exact
statement, normalized response, timings and samples.

Run measure_sql_query.py through orca-build with --source, --binary and
--go-binary pointing to that source checkout and the two release servers.
Five alternating pairs used a fresh application per trial, persistent
database caches, default pools, 20 warmups and 200 timed requests per
trial. Each authenticated Connect JSON request used a fresh HTTP connection.
All 2,200 requests agreed on two rows spanning explicit temporal scales and
a DST transition. History and audit counts matched, with no rows in audit.

| Metric | Go median (range) | Rust median (range) | (Go − Rust) / Go |
| --- | ---: | ---: | ---: |
| idle_pss_kib | 340327.00 (338949.00 to 341860.00) | 24543.00 (24421.00 to 24809.00) | 92.79% |
| median_pss_kib | 412988.00 (411079.00 to 428557.00) | 32449.00 (32246.00 to 32809.00) | 92.14% |
| sampled_peak_pss_kib | 488836.00 (478267.00 to 494377.00) | 32507.00 (32302.00 to 32869.00) | 93.35% |
| idle_rss_kib | 341944.00 (340628.00 to 343536.00) | 26664.00 (26428.00 to 26844.00) | 92.2% |
| median_rss_kib | 414664.00 (412758.00 to 430174.00) | 34570.00 (34308.00 to 34844.00) | 91.66% |
| sampled_peak_rss_kib | 490512.00 (479884.00 to 496056.00) | 34624.00 (34364.00 to 34904.00) | 92.94% |
| cpu_ms_per_request | 8.15 (7.60 to 8.25) | 7.55 (7.50 to 7.55) | 7.36% |
| p50_us | 12790.00 (12771.00 to 13487.00) | 14688.00 (14622.00 to 14706.00) | -14.84% |
| p95_us | 13610.00 (13427.00 to 27159.00) | 15256.00 (15209.00 to 15363.00) | -12.09% |
| p99_us | 15254.00 (13987.00 to 32163.00) | 15711.00 (15474.00 to 16054.00) | -3.0% |
| requests_per_second | 75.56 (53.05 to 75.85) | 67.43 (67.30 to 67.70) | 10.76% |

Rust used 92.14% less median PSS and 7.36% less CPU time per request in
this run. Its p95 latency was 12.09% higher and throughput was 10.76% lower.
Each target used SCRAM-SHA-256 over loopback. Go started with --ha and Rust
used its standard metadata configuration. A new application process started
each trial. Database startup and bootstrap are outside the timed samples.

Lower latency, CPU and memory are preferable. A positive difference in
requests per second means lower Rust throughput. Latency includes decoding.
Throughput includes comparisons and sampling. The process samples exclude
PostgreSQL, the Python client and browsers. Shared cgroup readings include
other processes. Sampling can miss peaks between observations. This pilot
covers a single client and a literal SELECT on a free workspace.
See benchmarks/results/sql-query-pilot.json. [CI on 5ab657d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49879132780) passed all seven jobs in 0:31:44.

### 2026-12-17 SQL editor request overhead


[CI 49879132780](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49879132780) on 5ab657d828923542994541d92345a106a5dfaae9 was pending at local freeze.

On base 5ab657d, incremental check took 9 s and 24 focused tests
took 65 s. The debug build took 69 s. The debug comparison took
104 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (580 passed, 5 ignored). One release build took 724 s.
The 12 affected suites took 189 s on that release, with 1027 paired
cases, 292 Connect-Web calls and 87 Rust checks. [CI on 22a18fb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49886065850) passed all seven jobs in 0:29:56.

Compared query results and redacted audit across the SQL editor, grants,
catalog reads, schema export, revisions and changelog. The MySQL and MariaDB
suites used --editor-only and --schema-only respectively.
See benchmarks/results/m2-editor-roundtrips-* for timing and suite totals.

### 2026-12-17 SQL editor pilot after request changes

Repeated measure_sql_query.py on c7b302db35341b4e549fb3332b06577dcf247a02 with the same
Go binary, script, statement, target version, toolchains, release flags and
measurement procedure as the PostgreSQL SQL editor pilot. Five alternating
pairs took 56 s. All 2,200 replies matched the earlier normalized
response and every request left history and a redacted audit record.

| Metric | Earlier Go | Earlier Rust | Go median (range) | Rust median (range) | (Go − Rust) / Go |
| --- | ---: | ---: | ---: | ---: | ---: |
| idle_pss_kib | 340327.00 | 24543.00 | 340461.00 (340114.00 to 342235.00) | 25193.00 (24912.00 to 25324.00) | 92.6% |
| median_pss_kib | 412988.00 | 32449.00 | 429698.00 (411838.00 to 432255.00) | 32448.00 (32203.50 to 33197.00) | 92.45% |
| sampled_peak_pss_kib | 488836.00 | 32507.00 | 474093.00 (473298.00 to 478023.00) | 32656.00 (32228.00 to 33233.00) | 93.11% |
| idle_rss_kib | 341944.00 | 26664.00 | 342108.00 (341816.00 to 343912.00) | 27256.00 (27024.00 to 27392.00) | 92.03% |
| median_rss_kib | 414664.00 | 34570.00 | 431400.00 (413404.00 to 433902.00) | 34602.00 (34316.00 to 35260.00) | 91.98% |
| sampled_peak_rss_kib | 490512.00 | 34624.00 | 475740.00 (475000.00 to 479700.00) | 34672.00 (34340.00 to 35296.00) | 92.71% |
| cpu_ms_per_request | 8.15 | 7.55 | 7.60 (7.55 to 8.15) | 7.40 (7.40 to 7.45) | 2.63% |
| p50_us | 12790.00 | 14688.00 | 12795.00 (12771.00 to 12840.00) | 14125.00 (13977.00 to 14151.00) | -10.39% |
| p95_us | 13610.00 | 15256.00 | 13573.00 (13374.00 to 13876.00) | 14761.00 (14565.00 to 14880.00) | -8.75% |
| p99_us | 15254.00 | 15711.00 | 14140.00 (14123.00 to 17473.00) | 15232.00 (14974.00 to 15605.00) | -7.72% |
| requests_per_second | 75.56 | 67.43 | 75.84 (75.69 to 76.12) | 69.97 (69.62 to 70.79) | 7.73% |

Rust p95 fell from 15.256 ms to 14.761 ms across these samples while Go
p95 moved from 13.610 ms to 13.573 ms. Rust throughput rose from 67.43
to 69.97 requests per second. The remaining gap in this run was 7.73%
lower throughput and 8.75% higher p95 than Go. Median PSS stayed near
32 MiB for Rust. This measurement does not isolate individual changes.

Positive percentages indicate a lower Rust value, including lower throughput.
The two runs used separate application processes and separate synthetic
databases. Differences between runs include host variation. Raw samples
are in benchmarks/results/sql-query-roundtrips.json. [CI on 22a18fb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49886065850) passed all seven jobs in 0:29:56.

### 2026-12-17 Redis editor collection windows


[CI 49886065850](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49886065850) on 22a18fb934d08484bf9d83552c9a9ff3b34bafa9 was pending at local freeze.

On base 22a18fb, incremental check took 10 s and 21 focused tests
took 54 s. The debug build took 56 s. The debug comparison took
13 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (581 passed, 5 ignored). One release build took 725 s.
The 5 affected suites took 174 s on that release, with 739 paired
cases, 200 Connect-Web calls and 87 Rust checks. [CI on 592d96b](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49894865486) passed all seven jobs in 0:33:40.

The first debug fixture lacked permissions for the new read commands.
The isolated test user received those commands on the same synthetic keys.
The comparison reused both binaries. Compared list and sorted set windows, ranks, key types, missing values,
expiry, partial errors, history and redacted audit on standalone Valkey.
Included revocation, changed statements, cross-database denial, CSV, JSON,
XLSX, REST and Connect-Web. MySQL used --editor-only, MariaDB --schema-only.
See benchmarks/results/m2-redis-ranges-* for timing and suite totals.

### 2026-12-17 MySQL and MariaDB duplicate key updates


Prior grouped CI pending.

On base 9fdfed9, incremental check took 17 s and 93 focused tests
took 82 s. The debug build took 88 s. The debug comparison took
26 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 726 s.
The 8 affected suites took 907 s on that release, with 605 paired
cases, 24 Connect-Web calls and 29 Rust checks. [CI on 592d96b](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49894865486) passed all seven jobs in 0:33:40.

Compared insert and conflict branches in one statement, rollback after a
subsequent duplicate insert, cancellation during a row lock wait and a
versioned release updating only the listed field. Recovery assertions use
the four crash task IDs so the new successful tasks cannot count as abandoned.
The serializable crash case includes a conflict update alongside a debit and journal increment. The Rust tests cover mixed backup exclusion, rollback preview rejection and secondary indexes.
See benchmarks/results/m2-mysql-upserts-* for timing and suite totals.

### 2026-12-17 MySQL and MariaDB prior backup errors


[CI 49894865486](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49894865486) on 592d96b092bcf733e7b4ef732d28f254659ba3c8 was pending at local freeze.

On base 592d96b, incremental check took 4 s and 50 focused tests
took 24 s. The debug build took 25 s. The debug comparison took
51 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 725 s.
The 4 affected suites took 394 s on that release, with 168 paired
cases, 12 Connect-Web calls and 3 Rust checks. [CI on 53b3b0c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49906232625) passed all seven jobs in 0:28:57.

Verified missing archive precedence, a persisted backup skip and an
unsupported conflict update after an ordinary update. Both engines compare
worker status, backup log details, log reads, audit, webhook delivery, history,
archive table counts and original rows against Go. Included cancellation
and interruption after archive commit in the same release suites.
See benchmarks/results/m2-prior-backup-errors-* for timing and suite totals.

### 2026-12-17 Tenant project execution roles


Prior grouped CI pending.

On base 289ca66, incremental check took 4 s and 50 focused tests
took 11 s. The debug build took 29 s. The debug comparison took
82 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 726 s.
The 12 affected suites took 787 s on that release, with 305 paired
cases, 12 Connect-Web calls and 11 Rust checks. [CI on 53b3b0c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49906232625) passed all seven jobs in 0:28:57.

The first debug assertion expected tabs instead of the psql pipe separator. Reused both binaries after fixing the fixture. The login can write even without membership in the owner role. Compared
role switch denial, a quoted database owner, membership grant, transactional
rollback, autocommit and a subsequent non-tenant task. Checked current_user
in target rows alongside task status, log, audit, history and delivery.
Both InnoDB DML suites enabled the PostgreSQL project option.
See benchmarks/results/m2-task-tenant-* for timing and suite totals.

### 2026-12-17 PostgreSQL tenant migration ownership


[CI 49906232625](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49906232625) on 53b3b0c6fc5bc1318e7bf0ca4b157a190c69a660 was pending at local freeze.

On base 53b3b0c, incremental check took 4 s and 50 focused tests
took 9 s. The debug build took 30 s. The debug comparison took
88 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 725 s.
The 11 affected suites took 467 s on that release, with 274 paired
cases, 12 Connect-Web calls and 7 Rust checks. [CI on ae87d81](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49915460903) passed all seven jobs in 0:30:59.

Compared role selection errors inside prior backup and the owner of both
archived and newly created tables. A non-inheriting release login exercises
partial success, retry and revision skips. Compared task and archive logs,
rollback previews, changelog, target rows, metadata and delivery.
See benchmarks/results/m2-tenant-migrations-* for timing and suite totals.

### 2026-12-17 PostgreSQL tenant provisioning and schema releases


Prior grouped CI pending.

On base c3e4793, incremental check took 3 s and 50 focused tests
took 10 s. The debug build took 17 s. The debug comparison took
20 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 726 s.
The 8 affected suites took 374 s on that release, with 171 paired
cases, 16 Connect-Web calls and 14 Rust checks. [CI on ae87d81](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49915460903) passed all seven jobs in 0:30:59.

Compared the owner of a declarative table across create, unchanged,
failed and corrected releases. A denied driver must retain the last
release and schema with only the file event. Provisioning uses a maintenance
database whose owner cannot create databases. Checked project scope, audit,
reservation failure, cancellation and restart.
See benchmarks/results/m2-tenant-provisioning-* for timing and suite totals.

### 2026-12-17 PostgreSQL tenant SQL summary reports


[CI 49915460903](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49915460903) on ae87d81b5838e528a3901e4f674cb5c1f8d22169 was pending at local freeze.

On base ae87d81, incremental check took 10 s and 67 focused tests
took 64 s. The debug build took 67 s. The debug comparison took
34 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 727 s.
The 9 affected suites took 362 s on that release, with 251 paired
cases, 76 Connect-Web calls and 2 Rust checks. [CI on 73983eb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49924359544) passed all seven jobs in 0:28:16.

Compared a login denied access to the database owner role and a subsequent
membership grant. Checked persisted PlanCheckRun results and API reads, release
advice, authorization, project state, audit, REST and Connect-Web. Rechecked
migration execution and backup using the same owner lookup.
See benchmarks/results/m2-tenant-reports-* for timing and suite totals.

### 2026-12-17 InnoDB SQL summary reports


Prior grouped CI pending.

On base b9afc78, incremental check took 2 s and 67 focused tests
took 45 s. The debug build took 15 s. The debug comparison took
67 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (582 passed, 5 ignored). One release build took 726 s.
The 8 affected suites took 240 s on that release, with 458 paired
cases, 164 Connect-Web calls and 44 Rust checks. [CI on 73983eb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49924359544) passed all seven jobs in 0:28:16.

The first MySQL debug comparison exposed a missing STATEMENT_TYPE_UNSPECIFIED. Kept this distinct classification for both InnoDB engines. Checked constant projections against synchronized project databases in
the MySQL editor and MariaDB schema suites. Compared persisted plan reports,
GetPlanCheckRun, anonymous denial, REST and Connect release checks, risk,
audit and unchanged releases, sheets and references.
See benchmarks/results/m2-innodb-reports-* for timing and suite totals.

### 2026-12-17 INSERT VALUES summaries


[CI 49924359544](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49924359544) on 73983eb9b65ad4e1515f587e74dfbb8df0400ed7 was pending at local freeze.

On base 73983eb, incremental check took 3 s and 70 focused tests
took 50 s. The debug build took 52 s. The debug comparison took
137 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (585 passed, 5 ignored). One release build took 728 s.
The 10 affected suites took 304 s, including licensed loopback tests, with 514 paired
cases, 180 Connect-Web calls and 52 Rust checks. [CI on 9427d13](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49929657085) passed all seven jobs in 0:32:45.

A first PostgreSQL debug run stopped on the JSON metadata column.
Switched to json_array_elements for schema and table lookup.
Licensed tests used the workspace test server and a pinned Go build with
a temporary signing key. Compared template selection for two sheets on
one database, per-table CEL variables, affected rows and constant SELECT.
Compared persisted plan reports and GetPlanCheckRun for PostgreSQL,
MySQL and MariaDB. Covered three inserts into two tables, a synchronized
PostgreSQL row count, Connect-Web binary and JSON reads, inline and
referenced release files, anonymous denial, audit, unchanged release
state and an empty PostgreSQL target after checks.
See benchmarks/results/m2-insert-reports-* for timing and suite totals.

### 2026-12-17 PostgreSQL VALUES review


[CI 49929657085](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49929657085) on 9427d13d0921aad8bedac3c846c311d6448136f1 was pending at local freeze.

On base 9427d13, incremental check took 3 s and 103 focused tests
took 43 s. The debug build took 44 s. The debug comparison took
78 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (586 passed, 5 ignored). One release build took 727 s.
The 9 affected suites took 507 s, including licensed loopback tests, with 628 paired
cases, 88 Connect-Web calls and 89 Rust checks. [CI on 14db48e](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49935468872) passed all seven jobs in 0:35:03.

Compared multi-row text with escaped quotes and nested punctuation,
boolean and NULL values, and mixed write batches. Checked thread posting,
retention, supersession, restart and approval selection. Licensed rule
tests use the workspace loopback server and a temporary signing key.
See benchmarks/results/m2-insert-review-* for timing and suite totals.

### 2026-12-17 Redis migration scripts


[CI 49935468872](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49935468872) on 14db48e7ed31ea4a09afabd23ed63092c1102685 was pending at local freeze.

On base 14db48e, incremental check took 4 s and 64 focused tests
took 43 s. The debug build took 48 s. The debug comparison took
31 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (587 passed, 5 ignored). One release build took 728 s.
The 8 affected suites took 980 s, including standalone loopback tests, with 238 paired
cases, 36 Connect-Web calls and 24 Rust checks. [CI on f1ed09d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49942275923) passed all seven jobs in 0:32:41.

Compared independent Valkey targets using the pinned Go and Rust servers.
Checked initial baseline, command offsets, missing keys, session-local SELECT,
partial effects after WRONGTYPE, canceled work, queued work on restart
and expiry of a stale owner. Verified schema and changelog state.
See benchmarks/results/m2-redis-task-* for timing and suite totals.

### 2026-12-17 Redis arguments and backup markers


Prior grouped CI pending.

On base 39cc6b8, incremental check took 3 s and 65 focused tests
took 43 s. The debug build took 50 s. The debug comparison took
61 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (588 passed, 5 ignored). One release build took 727 s.
The 5 affected suites took 186 s, including standalone loopback tests, with 202 paired
cases, 36 Connect-Web calls and 21 Rust checks. [CI on f1ed09d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49942275923) passed all seven jobs in 0:32:41.

Compared command ranges for UTF-8, quoted and escaped values, blank
lines, CRLF and binary replies. Verified integer and collection mutations,
prior backup and skip markers, partial effects after errors, cancellation
before claim and recovery of queued tasks. The 600 s HA grace window
was measured on the parent and awaits exact-revision CI here.
See benchmarks/results/m2-redis-scripts-* for timing and suite totals.

### 2026-12-17 Redis editor arguments


[CI 49942275923](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49942275923) on f1ed09da765419ca39720d6904dc7f7a3a5e0922 was pending at local freeze.

On base f1ed09d, incremental check took 10 s and 74 focused tests
took 60 s. The debug build took 64 s. The debug comparison took
16 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (589 passed, 5 ignored). One release build took 724 s.
The 6 affected suites took 252 s, including standalone loopback tests, with 776 paired
cases, 204 Connect-Web calls and 91 Rust checks. [CI on 29afb2e](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49961438812) passed all seven jobs in 0:34:46.

Compared quoted UTF-8 fields, escaped spaces, empty arguments,
case-insensitive commands, REST and Connect-Web reads, exports, member
and anonymous access, history and audit. Included task command recovery
and related SQL editor and grant checks. MySQL and MariaDB ran with
--editor-only and --schema-only respectively.
See benchmarks/results/m2-redis-arguments-* for timing and suite totals.

### 2026-12-17 Release INSERT limits


Redis editor e6e25ee shares this integration run.

An initial ReviewRun fixture failed after 10 s because db_schema.metadata
uses json. Casting the fixture to jsonb let the same binary complete
all 26 MySQL and MariaDB review comparisons. The timings below count
successful comparisons.
The first debug pass on e6e25ee covered the release and report paths
before integrating the InnoDB ReviewRun changes. The timings file
separates these initial debug binaries from the integrated revision.
For the combined changes, incremental check took 5 s and 107 focused tests
took 46 s. The debug build took 48 s. All debug comparisons took
128 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (591 passed, 5 ignored). One release build took 730 s.
The 16 affected suites took 1256 s, including standalone loopback tests, with 1128 paired
cases, 188 Connect-Web calls and 135 Rust checks. [CI on 29afb2e](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49961438812) passed all seven jobs in 0:34:46.

Compared Connect and REST replies, authorization, audit and release
state on inline and stored sheets. Checked repeated findings, UTF-8,
warning and error levels, statement boundaries and combined totals.
MySQL and MariaDB ran editor and schema checks respectively, plus DML
and backup suites on both. Checked default ReviewRun thread posting,
retention and supersession on synchronized InnoDB multi-target writes.
See benchmarks/results/m2-release-limits-* for timing and suite totals.

### 2026-12-17 Redis transactions and versioned releases


[CI 49961438812](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49961438812) passed all seven jobs on
29afb2e6db540b2f2968ae702bafed2a09c60f25 in 34 min 46 s.

On base 29afb2e, the final incremental check took 17 s and 67 focused tests
took 77 s. The debug build took 89 s. The versioned-only debug comparison took
19 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (592 passed, 5 ignored). One release build took 730 s.
The 9 affected suites took 685 s, including standalone loopback tests, with 313 paired
cases, 44 Connect-Web calls and 27 Rust checks. [CI on 02e58b3](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49967334800) passed all seven jobs in 0:28:59.

The earlier debug cancellation and transaction checks took
86 s and
112 s respectively.
One known difference after the first Redis command remains.
An initial validator probe emitted four Go observations, then failed
while unpacking its scratch return value. Only the paired verifier
counts toward this result. The combined verifier covers EXEC, DISCARD,
a nested command error followed by a successful write and a failing
command after EXEC. A Rust guard checks revocation before EXEC.
Versioned tasks compared GetTaskRunLog, revisions, a second-file failure, retry and an already
applied release. MySQL and MariaDB ran their DML suites.
A metadata trigger held the first command log while BatchCancelTaskRuns
ran. Both servers returned 200, recorded one audit entry and canceled
the run without changing the key. After restart, cancellation before
the second command diverged. Go completed the script and deleted the
key. Rust stopped and kept the first SET. This difference is excluded
from the matched count. A Rust guard revoked the running status at
log insertion and checked that the following DEL never executed.
See benchmarks/results/m2-redis-cancel-* for timing and suite totals.

### 2026-12-17 Engine selection for plan, release and review checks


[CI 49967334800](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49967334800) on 02e58b3a5739d8e3ba634622e00b8e040d780f2a was pending at local freeze.

On base 02e58b3, incremental check took 3 s and 45 focused tests
took 52 s. The debug build took 54 s. The debug comparison took
61 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (594 passed, 5 ignored). One release build took 727 s.
The 10 affected suites took 453 s, including standalone loopback tests, with 689 paired
cases, 92 Connect-Web calls and 89 Rust checks. [CI on 4465000](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49971414852) passed all seven jobs in 0:35:30.

Compared unsupported advice and report results, release file ordering
for referenced and inline SQL, and mixed target risk levels. Checked
review comment creation, retention and supersession with and without
a PostgreSQL target. A Rust guard left a stale cross-project target
unclaimed while a sibling completed. Engine capability fixtures use
metadata only for the additional engines.
See benchmarks/results/m2-check-capabilities-* for timing and suite totals.

### 2026-12-17 Instance onboarding and Neon discovery


[CI 49971414852](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49971414852) passed all seven jobs on
4465000ddfa1de10ea8d22b204736e04e5721344 in 35 min 30 s.

On base 4465000, incremental check took 10 s and 25 focused tests
took 64 s. The debug build took 70 s. The debug comparison took
69 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (596 passed, 5 ignored). One release build took 933 s.
The 10 affected suites took 104 s, including standalone loopback tests, with 473 paired
cases, 88 Connect-Web calls and 2 Rust checks. [CI on e1cfa8c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50003045347) passed all seven jobs in 0:33:26.

Compared project resolution, workspace and project IAM, consumed
reservations, audit records and unchanged sample and instance tables.
Exercised Connect, the REST path binding and JSON and binary Connect-Web
clients against external PostgreSQL metadata. A loopback TLS fixture
covered Neon pagination, provider errors and partial branch results.
The initial fixture required an unavailable openssl executable. The shared
Go certificate helper now issues the provider test certificate. The first
paired run exposed extra error details in Rust audit records. Preserve
those details on the wire and omit them from persisted provider statuses.
Go and Rust exchanged continuation tokens in both directions. No live
Neon credentials were used. Two previously reviewed differences in
instance host and port filters are excluded from the matched count.
Go returns SQLSTATE 42P18 where Rust returns the filtered instance.
See benchmarks/results/m2-sample-instance-* for timing and suite totals.

### 2026-12-17 Ordered Neon instance import


[CI 50003045347](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50003045347) passed all seven jobs on
e1cfa8cd2b47fd3b1a2f97e737fa7ff4cb07c958 in 33 min 26 s.

On base e1cfa8c, incremental check took 3 s and 26 focused tests
took 45 s. The debug build took 45 s. The debug comparison took
32 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (597 passed, 5 ignored). One release build took 935 s.
The 10 affected suites took 130 s, including standalone loopback tests, with 439 paired
cases, 92 Connect-Web calls and 2 Rust checks. [CI on 9fb70b3](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50008357022) passed all seven jobs in 0:36:59.

An initial check caught message ownership and enum errors. The first
debug comparison found a missing HTTP mount. After mounting the route,
the paired audit exposed an absent password field. Preserve its presence
with an empty value, including on invalid requests.
The web verifier now registers google.rpc.ErrorInfo as the React client
does. Its initial JSON probe failed without the Google RPC registry.

Compared batch admission, project and workspace authorization, REST
bindings, JSON and binary Connect-Web, provider errors, credential
redaction and input order across more than four entries. Ran
benchmarks/verify_neon_target.py with the same --source, --binary and
--go-binary as verify_neon.py. An isolated Linux namespace resolved the
test endpoint to a local PostgreSQL TLS server. Compared provider and
manual passwords, partial success, failed authentication, metadata
rollback, duplicate registration and concurrent writes. Two previously
reviewed SQLSTATE 42P18 differences in instance filtering remain excluded.
See benchmarks/results/m2-neon-import-* for timing and suite totals.

### 2026-12-17 Review ordering and blocked completion


[CI 50008357022](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50008357022) on 9fb70b375ec45027952662238b5eb87502106d22 was pending at local freeze.

On base 9fb70b3, incremental check took 3 s and 36 focused tests
took 45 s. The debug build took 49 s. The debug comparison took
40 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (598 passed, 5 ignored). One release build took 738 s.
The 6 affected suites took 312 s, including standalone loopback tests, with 487 paired
cases, 16 Connect-Web calls and 89 Rust checks. Full CI pending.

Before the change, the mixed MySQL and MariaDB probe on 9fb70b3
recorded statement lines 1,2,1,2 in Rust and 1,1,2,2 in Go. A 22 second
lock on an earlier finding left Rust attempt 2 RUNNING after release.
The pinned Go server finished it. Reproduced with the debug binaries
using the mixed subset of verify_review_findings.py and
verify_review_contention.py.

After the change, compared database and ListIssueComments ordering,
target reversal, supersession and sampling. The locked attempt retained
its heartbeat, another issue finished while it waited, and releasing
the finding allowed exactly one completion. Verified replacement,
shutdown cancellation, restart recovery and automatic rollout gates.
Holding both writers indefinitely can still delay other completions.
See benchmarks/results/m2-review-order-* for timing and suite totals.

### 2026-12-17 PostgreSQL nullable updates


[CI 50014788867](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50014788867) on 09993012bd2dd0be5567b54523fc519941328022 was pending at local freeze.

On base 0999301, incremental check took 3 s and 60 focused tests
took 41 s. The debug build took 47 s. The debug comparison took
139 s. Both descriptor checks, fmt, strict Clippy and workspace
tests passed (599 passed, 5 ignored). One release build took 737 s.
The 8 affected suites took 358 s with 187 paired
cases, 8 Connect-Web calls and 11 Rust checks. Full CI pending.

The first guard test exposed DEFAULT being accepted as an arithmetic
operand through the identifier pattern. Restrict unquoted DEFAULT to a
complete assignment while allowing quoted identifiers and literals.
Compared target rows, task logs, changelog, delivery and audit for
DEFAULT, COALESCE and NULLIF. A duplicate key in a second statement
rolled back the first update. Verified that the prior backup contained
the original row, preview preserved the intended assignment fields and
applying the generated SQL restored the target. Coverage includes
statement delimiters inside strings. Nested SQL expressions remain open.
See benchmarks/results/m2-pg-null-writes-* for timing and suite totals.
