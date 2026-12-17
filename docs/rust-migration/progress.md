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

## M2 session store acceptance recorded before implementation

Port all six methods in backend/store/web_refresh_token.go against the unchanged
full pinned LATEST.sql, using separately seeded disposable Go/Rust databases.
Compare returned records, missing-token behavior, unique/FK errors and table effects.
Verify atomic consume under deterministic row-lock contention (one winner),
user-wide revocation isolation, strictly-before-NOW expiry cleanup, metadata-issued
created_at, and principal email ON UPDATE CASCADE. Use a bounded PostgreSQL pool;
no production connection, database migrations or auth success stub. Account, policy,
transport, audit and full rotation remain required subsequent parts of M2.


## M2 PostgreSQL session store implemented (2026-12-12)

Previous turn classified as progress: token code, cross-language evidence and commits
changed authoritative state. Resumption verified clean worktree/source pin and CI
43be518 (run 48926352381) completed successfully.

Ported all six web_refresh_token methods, with bounded pooled test connections,
atomic consumption and explicit database errors. Differential release-binary gate
passed 28 cases on separate full-schema PostgreSQL databases, including 16 concurrent
consumers per backend (one winner), strict NOW() boundary, revocation/FK/error paths
and table snapshots. Formatting, clippy, two Rust token tests, release build, existing
token interoperability and 64 HTTP regression cases passed. CI now installs the local
PostgreSQL prerequisite and runs the session differential gate too.

Matrix has 91 entries: metadata implementing, session store implemented; cancellation,
metadata lifecycle/configuration and complete auth integration remain pending.
The probe is a development executable, not a Go sidecar used by the Rust app. No
benchmark/test server remains and source checkout is unchanged. Details/limits in
results.md and decisions.md.

Next required work: real principal/account + workspace membership resolution (including
service accounts/workload identities, direct/group/allUsers membership), profile/license
session-duration dependencies, cookie contracts and Connect transport, then wire actual
Refresh/Logout/Login/signup/project APIs and retained frontend. Keep original absolute
refresh expiry on rotation, consume before validation and record audit side effects.
Do not replace any of these with permissive callback/fake success paths. Also finish
token parser corner-case/subsecond gaps and request cancellation before their verification.

## M2 principal/membership acceptance recorded before implementation

Port uncached principal resolution with real PostgreSQL account, IAM and group
reads, preserving service/workload email dispatch, deleted/missing/empty-workspace
rejection, direct/group/allUsers membership, workspace collision isolation and
minimal machine-principal shape. Decode metadata using pinned protobuf descriptors
and test JSON aliases, unknown fields, timestamps and invalid values against Go.
Use actual source Store for the oracle with cache disabled/new instance per request;
cache lifetime/invalidation remains a separate parity requirement. No permissive
policy or fake account success path, and membership does not authorize an API action.


## M2 uncached principal/membership path implemented (2026-12-12)

Previous turn classified as progress: real session-store code and differential
PostgreSQL evidence were published. Resumption rechecked source/worktree and CI;
previous 27b7422 run 48926850940 completed successfully.

Added real account/IAM/group reads and source principal resolution for end users,
service accounts and workload identities. Descriptor-backed metadata JSON preserves
Go protojson aliases/unknown fields/timestamps/enums; fixed a measured duplicate-alias
mismatch. Source-generated descriptor artifact is embedded, with reproducible exporter,
manifest and licensing provenance. No source checkout edits or Go runtime delegation.
40 principal/membership + 24 JSON cases passed against real Go Store/isolated metadata.
Formatting, clippy, four Rust tests and release bins/examples build passed. Matrix
has 93 entries; principal feature remains implementing because cache and request
context parity/integration are incomplete. Detailed scopes are in results.md.

Next: finish Connect/protobuf transport interoperability and the profile/license,
cookie and audit dependencies needed to expose real session/auth handlers; retain
absolute refresh expiry and subject/workspace binding. Port cached reads/invalidation,
request cancellation and remaining token decoder gaps before declaring auth verified.
Then complete signup/login, project listing and retained-frontend E2E. Full backend,
engines/jobs/integrations and performance parity remain active requirements.

## M2 Connect runtime probe acceptance (before implementation)

Evaluate the actual connectrpc Rust runtime against pinned Connect-Go using isolated
synthetic transport-only methods (not fake Bytebase business endpoints). Exercise
JSON and protobuf unary messages, headers/multiple cookies, errors, invalid requests,
version/method behavior and deadlines. Invoke through the same Connect-web library
versions used by the retained frontend when available. Keep every wire discrepancy
visible; do not claim this probe implements auth/audit or universal protocol parity.
Candidate code is development-only until its compatibility/gaps are evaluated.


## M2 Connect runtime evaluation implemented (2026-12-12)

Previous turn was progress: principal/database/descriptor code and verification were
published. Resumed from clean worktree and revalidated CI 9254b89: run 48927575924
completed successfully. Source revision remains fixed.

Added connectrpc 0.10.0/buffa-types 0.9.2 as dev-only candidates, an isolated synthetic
server, actual Go runtime reference and exact-version Connect-web client probe.
44 wire comparisons show default 12/22 equality and source-settings/adapter 16/22;
eight real Connect-web scenarios pass. Six source-settings error-message differences
remain OPEN. The production Rust server still has no fake Bytebase RPC implementations.
Known differences are explicit data and checked by the regression gate; a passing
probe gate is not a Connect parity claim. Details in connect-runtime-evaluation.md.

Prototype source settings resolved observed body-size, gzip, GET and charset
mismatches in this fixture. This evidence supports continued candidate integration
work, not final adoption or backend completion. Matrix transport remains implementing;
all broader auth, authorization, frontend, engine/job and performance requirements
remain active. No test servers remain.

Next: address remaining Connect error shapes/messages and real v1 message generation,
then integrate actual auth handlers with the already ported token/session/principal
components and real profile/license/cookie/audit dependencies. Keep cache, request
cancellation, token parser gaps and full frontend workflows in the acceptance scope.

## M2 Logout vertical slice acceptance (before implementation)

Expose actual /bytebase.v1.AuthService/Logout (JSON and binary empty request), using
existing metadata secret, real principal/membership checks, refresh-token deletion,
clearing both cookies and workspace audit rows. Preserve allow_without_credential:
invalid/expired access JWT proceeds anonymously, malformed Authorization format fails
before handler; metadata deletion/audit failures are logged and do not turn logout
into failure. Compare full pinned Go app responses and both DB side effects on isolated
metadata. Keep existing transport codec/cache/config gaps explicit; no fake login.


## M2 actual Logout vertical slice implemented (2026-12-12)

Previous turn was progress: executable protocol evidence changed runtime decisions;
CI 48ccd5d run 48928395934 passed. This turn resumed clean and advanced beyond the
synthetic probe to an actual product route, using real metadata/session/principal/
audit code rather than fake account or policy responses.

/bytebase.v1.AuthService/Logout now handles JSON and binary, real global secret,
auth token/header/cookie precedence, session revocation, two clearing cookies and
workspace audit rows with workload provenance. Genuine deletion/audit DB failures
preserve source best-effort responses. Forty-two full-app differential requests and
eight real AuthService Connect-web calls pass. Metadata descriptors now include
AuditLog and ServerConfigPayload; exporter/provenance updated. Matrix has 94 entries;
Logout is implemented with explicit integration gaps, auth remains implementing.

Six Rust tests plus fmt/clippy/release build pass. Exact commands/evidence/scopes in
results.md and logout-slice.md. Source is unchanged; all task servers/temporary DBs
are removed. Go is only the development oracle.

Next required work: Login/Refresh/signup and project listing through retained frontend;
port real profile/license duration and cookie issuance, workspace resolution and
password/lockout/MFA dependencies. Also complete stdout/runtime audit configuration,
source cache invalidation/TTL, cancellation windows and known protocol/token parser
gaps before marking auth verified. Full backend engine/job/integration/metadata/
packaging/performance requirements are unchanged and remain active.

Logout compression follow-up: applied the source minimum compression size and gzip
negotiation behavior to the real route. Added JSON/binary gzip requests and compared
response Content-Encoding as well as decoded body. Release full-app gate now passes
42 HTTP cases plus eight Connect-web calls; fmt/clippy/six tests/release build pass.

## M2 license/session policy acceptance (before implementation)

Port signed license verification/effective entitlement and session duration/cookie
rules using actual workspace settings and pinned plan feature data. Verify configured
RSA public keys, v1 kid, issuer/audience, nbf, plan, workspace-binding and expiry/Free
fallback exactly as source. Never replace unknown policy/license evaluation with an
unconditional grant. Test generated ephemeral RSA-signed fixtures against original
Go LicenseService and auth header functions with real Store/isolated metadata; keep
cache/operational license APIs and key signing outside this checkpoint's claim.

## M2 signed license/session policy dependency implemented (2026-12-12)

Previous turn made progress through real Logout and gzip behavior. Resumption verified
95c48bc remote CI run 48929416668 completed successfully; source pin is unchanged.

Added trusted RSA license verification/effective subscription, actual source plan
features, scoped SYSTEM/WORKSPACE_PROFILE reads, duration/rotation rules and minted
session cookie issuance. Exact source public keys and exported full plan configuration
are reproducible. No license signing keys or Go runtime delegation are introduced.
74 cases pass against original Go LicenseService/header bodies and real Store on two
isolated PostgreSQL schemas; invalid signature/payload, two paid workspaces, malformed
metadata and genuine DB failure are covered. Eight Rust tests, fmt/clippy, release
bins/examples, plan export check and 64 HTTP regression cases pass. Raw commands and
limitations: results.md and session-policy.md. CI now runs this gate and uploads evidence.

Matrix has 96 entries. Session policy dependency implemented; license overall remains
implementing due cache/operational APIs and explicit corner cases. Runtime still only
exposes Logout/health, not Login/Refresh. Test servers and temporary DBs were removed;
source checkout remains clean. Full backend migration remains ACTIVE.

Next required work: port Store.FindWorkspace/ListWorkspacesByEmail's deleted-workspace
and conditional CEL binding semantics for Refresh. They differ from general auth
membership resolution: evaluate request.time with source partial/unknown behavior;
never replace unsupported conditions with permissive success. Then expose real Refresh
with token consume before validation, original absolute expiry, subject/workspace
binding, real policy/cookies and audit, verified against the full Go application.
Continue Login/signup/project/frontend and all earlier recorded cache/protocol/token/
cancellation/engine/job/metadata/packaging/performance requirements.

## M2 CEL candidate evaluation acceptance (before implementation)

Evaluate cel-core 0.5.1 as a development-only candidate using source
common.EvalBindingCondition directly. Match declared IAM variables, string extension
and request.time; compare true/false/error outcomes for known, missing/residual,
invalid, short-circuit, timestamp, string and comprehension expressions. Keep raw
errors and every difference visible; a reproducible evaluation gate is not CEL parity.
Do not expose Refresh until its real conditional workspace-discovery dependency works.

## M2 CEL candidate evaluation checkpoint (2026-12-12)

Published signed license/session dependency as e0854b8. Its CI run 48930372454 was
observed live after Rust/HTTP/token gates passed; completion is not claimed here.

Traced actual Refresh -> FindWorkspace -> ListWorkspacesByEmail -> EvalBindingCondition.
Added cel-core 0.5.1 only as a dev candidate and tested actual Go common function.
134 comparisons (67 expressions under explicit UTC and Asia/Ho_Chi_Minh) give 101
identical outcomes and 33 open differences: 32 missing/residual cases error in the
candidate instead of source partial-evaluation acceptance; one timestamp-string
condition allows in the candidate but denies in Go under Asia/Ho_Chi_Minh. The latter
is an explicit authorization discrepancy, not normalized away. Candidate is not wired
into any app policy path. No permissive error-to-allow fallback was introduced.

Reviewed discrepancy fixture and raw error/boolean evidence are saved; default CI
checks that the experiment reproduces rather than claiming parity. Eight existing
Rust tests, fmt/clippy and release bins/examples pass. Normal app dependency graph
excludes cel-core. Detailed commands/evidence in results.md and cel-runtime-evaluation.md.
Matrix now has 97 entries; CEL and authorization remain implementing. Source unchanged,
reference/candidate exited and no task services remain. Full migration stays ACTIVE.

Next: implement correct checked CEL unknown propagation and source timestamp behavior
(or evaluate another engine with explicit dependency/FFI provenance), then compare real
conditional workspace SQL, groups/collisions/deletion/error paths against Go Store.
Only after that prerequisite, integrate actual Refresh with existing token/session/
principal/license/cookie/audit dependencies. All previously recorded full backend and
frontend/workflow/performance requirements remain active; this experiment is not a
user-requirement or permission blocker.

## M2 checked partial CEL/workspace discovery acceptance (before implementation)

Previous turn is progress: e0854b8/49e1316 added signed policy dependencies and measured
33 CEL differences. Resumption found clean destination/source and live CI 48930818014;
earlier e0854b8 CI was cancelled by newer head, not a test failure.

Extend a pinned Rust CEL implementation with a distinct unknown value, source logical
and strict-function error/unknown precedence, comprehensions/collections and retained
timestamp zone semantics. Preserve compile/type checking; never reinterpret arbitrary
errors as permission. Retain upstream source/license provenance and baseline candidate
probe. Require exact outcome equality against actual Go EvalBindingCondition on original
fixtures plus generated boolean/error/unknown combinations and temporal/collection
boundaries before using the evaluator in scoped workspace discovery. Then compare
FindWorkspace/ListWorkspacesByEmail reads against actual Go Store on isolated full
schemas, including colliding group names, conditional/deleted workspaces and real
metadata failures. Full CEL conformance and live Refresh still require their own evidence.

## M2 checked partial CEL + conditional workspace reads implemented (2026-12-12)

Previous turn classified as progress; source/destination were clean on resumption.
49e1316 remote CI run 48930818014 is now confirmed successful (including signed
session policy, baseline CEL, full-app Logout and prior gates). No source change.

Added a pinned local Rust cel-core compatibility fork with distinct Unknown values,
checked partial evaluation, source error precedence/collection/comprehension semantics,
location-preserving timestamp strings and source duration bounds/parsing/conversions.
Broader fixtures found unsafe extra map/index operations; those are now rejected like
Go. Original unmodified candidate remains only a historical dev baseline. Licenses,
original hashes and a reproducible source patch are retained; no runtime Go or FFI.

Release gate passes 2488/2488 actual Go CEL outcomes (622 expressions, four explicit
TZs), closing the 33 baseline differences. Implemented actual scoped FindWorkspace/
ListWorkspacesByEmail reads and selected-binding/payload decode ordering. 47 real
Store comparisons pass on separate full-schema PostgreSQL DBs, including group email
collision isolation, CEL unknown/false/error handling, deletion, payload/SQL failures
and lookup ordering. Errors compare classification with raw text retained; no exact
API diagnostics claim. Full details and remaining limits: partial-cel-workspace.md.

Formatting, strict clippy, nine app tests plus 331 fork tests and 27 executable fork
doctests pass; two upstream illustrative doctests remain ignored as supplied upstream.
Release bins/examples pass. Original CEL baseline remains reproducible; descriptor
regeneration/hash match, 40 membership + 24 protoJSON and 64 HTTP regressions pass.
WorkspacePayload descriptor/provenance updated. CI now runs fork tests, source-patch
provenance, exact expanded CEL and conditional workspace gates with evidence uploads.
Matrix has 98 entries. Workspace read implemented; CEL/authorization/full auth remain
implementing. Source unchanged; all test processes and temporary DB clusters cleaned.

Next: directly verify and implement parser recursion/AST complexity, evaluation cost/
cancellation and API error boundaries before exposing policy reads on public Refresh.
Then integrate actual Refresh (consume before validation, original absolute expiry,
subject/workspace binding, real policy/cookies/audit) and validate full Go-app/retained
Connect-web behavior. Continue Login/signup/project/frontend, cache/protocol/token
corner cases and all full backend/engine/job/metadata/packaging/performance milestones.
Full migration remains ACTIVE; no user-input or authorization blocker exists.

## M2 CEL resource boundaries and real Refresh acceptance (before implementation)

Previous turn is progress: d8c236b introduced checked partial CEL and actual workspace
reads. Resumption finds clean worktree/source and CI 48932195902 live, not terminal.

Measure Go parser/codepoint/AST/unary/boolean limits directly, then bound the Rust
parser/checker stack without inventing an authorization success fallback or arbitrary
cost budget absent from source. Preserve source unchecked/cancel-free CEL evaluation
semantics and measure request deadline/state windows separately.

Expose actual AuthService/Refresh with atomic consume before expiry/user/signature/
workspace validation, absolute refresh expiry on rotation and real session policy/
cookies. Source Refresh has no audit annotation, unlike Logout: assert it creates no
audit rows instead of adding an invented audit trail. Compare full pinned Go app on
isolated DBs, JSON/protobuf/gzip, repeated/replayed/concurrent requests, CEL selection,
malformed metadata and actual deletion/insert failures. Test with retained Connect-web.
Use source HA option to disable metadata caches in the full-app oracle when testing
live metadata mutations; default/warm cache behavior remains explicit pending scope.

## M2 real Refresh and selected CEL resource boundaries implemented (2026-12-12)

Resumed the authorized work after an execution-context change; same implementation
scope and no worker agents. Previous goal turn is progress: d8c236b added actual
conditional workspace reads; CI 48932195902 is now confirmed successful. Existing
uncommitted Refresh/resource work was inspected and completed rather than restarted.

Actual /bytebase.v1.AuthService/Refresh now consumes the hashed session before further
validation, checks the real end user, signed access-token subject/workspace and
conditional membership, then issues JWT/opaque cookies and inserts a new hash with
the original absolute expiry. It uses real license/profile policy with startup-selected
trusted dev/prod keys. Source Refresh has no audit annotation; no audit row is created.
Shared routing/Logout moved to src/auth/service.rs without inventing a Login endpoint.

Release full-app gate has 105 comparison records plus 12 actual AuthService Connect-web
calls. It checks response/cookie/claims and DB state, replay, malformed/expired/mismatched
credentials, condition/deletion decisions, real consume/user/insert errors, row-locked
timeout/disconnect and 16 consumers per backend with one rotation winner. Four malformed-
metadata diagnostic texts differ and are preserved in a reviewed explicit fixture;
status/code/cookies/consumption/audit outcomes match. A passing gate is not an assertion
of universal wire text parity. Full source Go app uses --ha for uncached metadata so
fixture mutations cannot be hidden by source caches.

Request-owned PostgreSQL tasks propagate deadlines/disconnects, report context errors,
retain pool slots through asynchronous cancellation/draining, and close canceled
connections rather than reuse them. The final lock gate waits until PostgreSQL confirms
cancellation before unlocking; it proves original rows survive that deterministic
window. Releasing a lock immediately after the Go timeout response exposed the source
asynchronous cleanup race, not a guaranteed no-side-effect deadline. Both observations
and limits are documented in refresh-slice.md.

CEL resource gate matches 32/32 shapes at source recursion/codepoint boundaries, long
logical/unary chains and multibyte strings. Parser guards reject deep source-invalid
ASTs, balanced logic prevents flat-chain stack overflow, unary parity follows Go, and
a dedicated 16 MiB stack handles accepted nesting. Source CEL has no configured cost
budget or cancellation context; no arbitrary policy budget or error-to-allow behavior
is added. Full arbitrary CEL resource/conformance scope remains incomplete.

Fmt, strict clippy, nine app tests, 331 fork tests, 27 executable doctests and release
bins/examples pass; two supplied illustrative doctests remain ignored. The one changed
unparser expectation follows source unary parity. Full-app Logout regression passes
42 HTTP requests plus eight Connect-web calls. Expanded CEL/workspace/principal/policy/
HTTP and artifact provenance gates are recorded in results.md. CI now reproduces
Refresh and parser resource evidence. Matrix has 99 entries; Refresh implemented,
full auth/CEL/cache/protocol/frontend/backend migration still ACTIVE.

Next: resolve exact parser diagnostics/token decoder edges and default/warm cache
semantics, extend paid-policy/API/deadline windows, then integrate Login/signup with
real password/attempt lockout/MFA/bootstrap dependencies and project listing through
the retained frontend. All engine/job/integration/metadata lifecycle/packaging and
performance milestones remain in scope; no permission/user-input blocker exists.

## M2 password credential/lockout acceptance (before implementation)

Previous goal turn is progress: actual Refresh, resource and cancellation evidence
were committed as 8ee992e. Resumption found clean destination/source and live CI
48934267426; no previous work restarted and no worker agents used.

Implement the source login credential dependency coherently: all three login_attempt
store operations, composite (identity, kind) isolation, credential quiet-window vs
EMAIL_CODE_SEND fixed-window semantics, refusal without timestamp mutation, strict
DB-time expiry and contending claims; then real getAndVerifyUser password flow using
normalized/validated email, claim before account lookup/bcrypt, actual account/end-user
or machine-principal resolution and clear-with-retry on success. Invalid syntax must
consume no slot; unknown/wrong-password accounts share lockout behavior. Return the
source credential result/errors, not a public success stub. Login workspace/provision,
restriction/MFA/token/profile/audit/response dependencies remain required before the
public Login endpoint. Evaluate Rust bcrypt against actual Go crypto code including
NUL, UTF-8, length, version/hash mutations and interoperability before adoption.

## M2 password credential + atomic lockout dependency implemented (2026-12-12)

Previous turn is progress: 8ee992e introduced the real Refresh route and executable
resource/cancellation evidence. This turn resumed clean and observed CI 48934267426
through completion: successful. No source changes or worker agents.

Ported all three login_attempt methods and the actual getAndVerifyUser credential
stage using existing account/user reads. SQL preserves per-kind window semantics,
refusal without extending locks, strict DB-time reset, structural byte cap, atomic
claim and selective clearing. Correct credentials reset only their password bucket,
retry clearing once and preserve source best-effort handling of persistent failure.
Invalid syntax consumes no slot; unknown and wrong-password accounts share lockout.
Deleted/machine results follow this source stage; subsequent Login admission remains
mandatory, and no public Login/password-only success endpoint was exposed.

Bcrypt 0.19.3's strict verifier initially rejected source-accepted historical framing.
Added source-framing adapter over the Rust raw crypto core plus subtle digest comparison;
matched Go NUL/length/version/cost/salt/hash-tail behavior on measured fixtures. Actual
Go generation and Rust cost-10 generation verify in both directions; oversized generation
is refused. Source email syntax/simple-case normalization is preserved, including the
measured Go/Rust U+0130 difference. Four CPU slots bound blocking bcrypt work.

123 differential records pass against original source auth helper bodies with actual
cache-disabled Store and two isolated full metadata schemas. Exact DB-time boundary
uses unchanged source store bodies with an explicit transaction DBTX adapter. Includes
20 claims with exactly five grants (also an observed locked-row variant), kind/identity
collisions, byte caps/expiry/purge, bidirectional bcrypt, common lockout, real first-
clear failure followed by success, both retries failing and a missing table. Raw
outputs, counters and timestamp invariants are retained. Full scope: password-credentials.md.

Fmt/clippy, eleven app tests, 331 fork tests, 27 executable doctests and release bins/
examples pass; two supplied illustrative doctests remain ignored. Principal/protoJSON
and actual Refresh regressions are recorded in results.md. CI now runs the credential
and lockout gate with artifacts. Matrix has 101 entries; these dependencies implemented,
full Login/auth/backend migration remains ACTIVE. Source and isolated-service cleanup
are checked; no production metadata or deployment used.

Next required work: general v1 Login message/codecs and full Login integration with
workspace resolution/provisioning, restriction/domain/license/reset policy, MFA/recovery,
IDP/email-code, user profile/response conversion and audit; no credential-only shortcut.
Continue signup/project listing/retained frontend, exact diagnostics/token/parser edges,
default/warm cache, broader deadlines and all engine/job/integration/metadata/packaging/
performance milestones. No user-input/authorization blocker exists.

## M2 MFA completion dependency acceptance (before implementation)

80ce5e7 published password credentials/atomic attempts with 123 differential records,
principal and Refresh regressions passing. Continue actual completeMFALogin:
verify source MFA token signature/kid/audience/time before consuming a guess; use
signed subject (never submitted email), reject absent codes without a slot, preserve
optional empty OTP presence/OTP precedence, common MFA lockout across freshly issued
tokens, actual global user read, source TOTP SHA1/six digits/30-second period/skew one,
constant-time recovery comparison and real user MFA update/clear-with-retry. Preserve
original login-method provenance and fallback for old/unknown methods. No API session
or public Login before remaining policy/provision/finalization dependencies.

Compare original Go helper bodies and actual Store on separate disposable schemas;
fixed-time OTP boundary/secret parsing, tampered/expired/early/wrong-audience tokens,
unknown/deactivated users, selective bucket reset, recovery replay/state preservation,
real write and clear failures and deterministic overlapping source recovery updates.
The source Login recovery helper uses read/replace UpdateUser, distinct from the
newer atomic ConsumeRecoveryCode used elsewhere: measure and disclose races rather
than assert stronger single-spend semantics. Keep caches/deadlines/enrollment/general
user mutations outside this dependency's parity claim.

## M2 MFA completion credential dependency implemented (2026-12-12)

80ce5e7 published the password/attempt stage; its remote CI 48935366698 is still being
observed (has reached full-app Logout). No worker agents or source modifications.

Implemented actual completeMFALogin credential behavior: existing token admission
before a claim, signed identity verbatim, absent/empty code presence and OTP priority,
real user reads, source TOTP and recovery metadata mutation, common MFA lockout and
selective best-effort clear/retry, preserved login method/fallback. Narrow real SQL
MFA replacement validates its returned metadata within the transaction. Pending fields
are dropped in storage while original result preserves them, following source.

214 release differential records pass original Go helper bodies plus actual uncached
Store on two full disposable schemas, including source token/secret parsing/time
shapes, 40 decoded secret lengths, signed subject/method, cross-token guess lockout,
real user/duplicate/empty/replayed recovery, metadata isolation, actual SQL exception/
no-row rollback, real clear retry and persistent best-effort failure. The observed
principal-row contention gate confirms two queued recovery UPDATEs, then two successful
spends and subsequent replay refusal in both implementations. Source read/replace
recovery race is disclosed, with no single-spend guarantee or permissive substitute.

Fmt, strict clippy, thirteen app tests, 331 fork tests, 27 executable doctests and
release bins/examples pass; two supplied upstream illustrative doctests ignored.
Password regression remains 123 cases; principal/protoJSON remains 40+24. New gate
and raw artifacts are in CI. Matrix has 102 entries. Schema/process cleanup passes;
source pin unchanged. Full Login and the full migration remain ACTIVE.

Next: Login workspace preference/last-workspace/member resolution and real provision/
restriction/license/challenge/reset/finalization/audit dependencies, general v1 codecs,
IDP/email-code and signup/project/frontend flows. Source recovery overlap, generic
JWT/parser/deadline/cache edges and all engine/job/integration/metadata/packaging/
performance work remain explicit scope. No authorization/user-input blocker exists.

## M2 Login workspace-selection acceptance (before implementation)

be229e5 records the completed MFA dependency and 214 comparisons. Continue the real
resolveWorkspaceForLogin helper with existing conditional WorkspaceStore/CEL reads:
preferred member workspace, valid last-login member workspace, then oldest active
member workspace; self-hosted allUsers vs SaaS exclusion; group scope/conditional
membership and fallback. Service accounts read their owning workspace directly,
ignoring end-user hints; workload identity is unsupported for Login. Empty end-user
result must remain empty (provisioning still required), never an invented default.

Compare unchanged Go helper with actual Store against isolated full metadata,
including preference precedence, removed/deleted/nonmember/conditional candidates,
group collisions, SA missing/deleted/case lookup/error, real SQL failures and a real
password->selection composition. Do not claim request.workspace parsing, provisioning,
role authorization, tie ordering, warm caches or full Login/API/frontend parity.

## M2 Login workspace selection implemented (2026-12-12)

80ce5e7 remote CI 48935366698 is successful. MFA be229e5 is pushed; remote CI
48936486104 is being observed. Source remains pinned/unmodified; no worker agents.

Real source helper now selects validated preferred/last/oldest eligible workspace,
with conditional direct/group membership and self-hosted/SaaS allUsers distinctions.
SA reads its actual owning workspace with simple lowercase/no trim and full source
column decoding. Missing SA/WI produce source errors. Empty end-user membership
remains empty, requiring real provisioning; no default/session stub or public Login.

55 release differential records pass original helper/actual Store on isolated schemas,
including three real password/key->selection compositions, preference/deletion/CEL/
group-scope cases and genuine table-read failures. 54 compare exact values; one malformed
workspace payload compares error prefix/class with raw parser-text difference retained.
All metadata is unchanged by selection. Password regression remains 123 cases.

Fmt/clippy, thirteen app tests, 331 fork tests, 27 executable doctests and release
bins/examples pass; two supplied illustrative upstream doctests ignored. CI includes
selection gate/artifacts. Matrix has 103 entries. Process/schema cleanup checked.
Next: real workspace creation/membership provisioning, request/audit workspace parsing,
restriction/license/reset/MFA issuance and Login codecs/finalization/audit; continue
IDP/email-code/signup/project/frontend and all remaining full-backend milestones.
No user-input/authorization blocker; full migration remains ACTIVE.

## M2 transactional workspace creation acceptance (before implementation)

328d484 records 55 verified Login-selection comparisons. Next implement the actual
Store.CreateWorkspace transaction needed by Login/signup provisioning: workspace,
all seven default settings, admin IAM/review/masking policies and default project;
additional typed setting payloads in source order; source nil payload handling and
failure/rollback boundaries. Export reproducible defaults from actual pinned Go
Store on disposable full schema, retaining source data/provenance without runtime Go.

Compare original real Go Store with Rust side effects and errors on independent
schemas, including custom/nil payload, exact semantic JSON defaults, extra AI/email/
unknown-enum settings, duplicate settings/workspace/project collision, real failure
at each write stage, full rollback, cross-workspace isolation and observed competing
creators. No system auth secret/schema migration, public workspace API, complete
provisioning/seat/permission/cache/runtime/performance parity is implied.

## PAUSED — user cleared the goal (2026-12-12)

Stop autonomous migration/delegation/publication at the user's goal-clear event.
Do not resume from this checkpoint without a new user instruction. Full backend
migration is incomplete; this is a pause, not goal completion.

Published latest checkpoint: be229e5 (real MFA completion), draft PR #1. Last observed
remote CI for it, 48936486104, is still in progress. Credential checkpoint 80ce5e7
CI 48935366698 is confirmed successful. Local committed but not pushed: 328d484
(Login workspace selection), with 55 release comparisons and password regression
123 passing, fmt/clippy/tests/release passing. No further pushes after goal clear.

Workspace creation is uncommitted work in progress: real SQL transaction implementation,
probe, reproducible defaults exporter and resources/workspace/defaults.json. Default
export/build/check and fmt/clippy/workspace tests passed; the already-running final
release build completed successfully while handling goal clear. No further gates were
started. Creation differential currently fails at
its first metadata comparison because the two fixture databases contain independently
random server_config.authSecret values. Workspace/settings/policies/project outputs
in that failure appear equivalent apart from DB clocks, but this is NOT a passed
behavior gate. On authorized resumption, seed one explicit common synthetic auth secret
before the comparison and assert it is unchanged, rather than ignoring auth mutation;
then run all remaining creation/rollback/contention cases and final gates. Additional
marshal diagnostics and transactional write ordering also remain to be verified.

The failed gate cleaned both probes and its disposable PostgreSQL cluster. Task-owned
local build tree already exited successfully before the stop signal was needed.
Source remains unmodified at the pinned revision.
Keep all local uncommitted artifacts for review/resumption; no production DB or deploy.

### 2026-12-12 resumed by explicit user request

The preceding pause is historical. Confirmed CI 48936486104 passed on be229e5.
Pushed 328d484 on migration/m0-m1-http, CI 48937474767 started.
Store.CreateWorkspace passed 30 release comparisons after seeding identical synthetic
server_config, checking transaction order and fixing Timestamp diagnostics. See results.md.
Next connect Login to the source's second membership lookup, singleton IAM patch and
new-workspace settings. Keep the full backend goal open and retain React/TypeScript.

### Login provisioning checkpoint after cba7473

Pushed cba7473 (workspace transaction). GitHub concurrency canceled 48937474767
on 328d484 when 48937641004 started on cba7473. The latter was building release
at last observation. Verify the latest PR head after each push.
Login provisioning passed 24 release comparisons plus all 55 selection regressions.
fmt, clippy, 371 workspace tests and release bins/examples passed. CI now includes
defaults drift, creation and provisioning. Next implement validateLoginPermissions,
getAccountRestriction, domain/plan checks and MFA challenge with signed fixtures.
Login remains unexposed. The rest of the backend inventory remains in scope.

### Account restrictions and challenge after dfdd440

Pushed dfdd440. CI 48937641004 on cba7473 was superseded, 48937972717 on
dfdd440 was running during local verification. Check the current PR head.
LoginPolicy compares 85 post-auth cases including five signed MFA challenges,
with three known parser diagnostics in results.md. Workspace tests (371),
fmt, clippy and release passed. Regressions ran from a temporary output
directory against release examples, 74 session policy, 55 workspace selection
and 24 provisioning passed. See benchmarks/results/m2-login-policy-*.
Next cover password reset decisions (including group seats, missing invites,
deleted accounts and MFA method), generateLoginToken, finalizeLogin, and the
pre-auth workspace and audit paths. Integrate real credential dispatch including
IDP and email codes. Public Login and the broader migration are incomplete.

### Login reset and access token checkpoint after 8fb2253

Pushed 8fb2253. Its CI 48938282164 reached the release build. Earlier patch
runs were superseded by the PR concurrency group. Check the latest head.
Expanded Login policy differential passed 111 cases (26 access tokens, five
challenges, three disclosed parser differences). Cargo fmt/clippy/workspace
tests/release passed. Rechecked principals (40 membership, 24 metadata),
session policy (74), selection (55), and provisioning (24) with temporary
result directories and release examples. See m2-login-reset-* logs.
Next finalizeLogin uses the authenticated snapshot for the response even after
writing last login fields. GetUserGroupsSnapshot uses the context workspace,
which can differ from the selected workspace. Test cookies, refresh rows,
nonfatal profile errors and post-write conversion errors before public wiring.

### Session finalization after 6bbe371

Pushed 6bbe371. Its PR run 48938580945 reached release build. Observe current
head after push. The new finalization gate passed all 12 cases, with two parser
diagnostic differences. Local fmt, clippy, 371 workspace tests and release passed.
Shared Refresh cookie issuance was retested using the full Go app, 105 cases and
12 Connect-Web calls (four existing reviewed parser differences). MFA 214,
Login policy 111, provisioning 24 and workspace selection 55 regressions passed.
See m2-login-finalize-* logs. The current draft PR is #1.

Next integrate pre-auth workspace resolution, credential dispatch, audit and
public Connect Login. The retained frontend/src/stores/app/auth.ts forces web
mode and follows Login with fetchCurrentUser, fetchServerInfo, loadWorkspace
and loadWorkspaceProfile. It uses the original user snapshot for isFirstLogin.
MultiFactorPage.tsx sends the preferred workspace, temporary token and either
OTP or recovery. Verify those follow-up APIs before claiming browser parity.
Full backend replacement remains active.

### Integrated password and MFA handler after 9784a26

Pushed 9784a26, run 48938886699 reached release build. Integrated anonymous
password and MFA Login through finalization and database audit. 29 comparisons
passed against the real Go HTTP app. Rust still uses examples/login_probe.rs
to call the handler directly. 42 Logout + 8 web calls and 24 provisioning
regressions passed after sharing the audit writer and active workspace read.
All four Cargo gates passed. See results.md and m2-login-core-* logs.
Next authenticateEmailCodeLogin must preserve the source ordering around
verification, workspace admission, provisioning and creation. Also pending
external identity providers, public Connect transport, validation, authenticated
context, audit streaming and the wider backend matrix. No React changes.

### Email code Login after e2ae016

Pushed e2ae016 (handler integration). Run 48939220326 reached release build.
Expanded the full-Go-app versus Rust handler comparison to 54 cases. All passed
with the email code branch and onboarding. Verified credential regression (123),
policy (111), provisioning (24), fmt/clippy/371 workspace tests/release. See
benchmarks/results/m2-login-email-* and decisions.md for source limitations.
The reference and probe use only synthetic data. Email sending is still pending.
Next read backend/store/idp.go, backend/api/v1/auth_service_idp.go and
backend/plugin/idp/oidc/oidc.go. Extend pinned metadata descriptors for IDP.
Global provider lookup differs from scoped listing. Browser-facing provider
config must expose only the allowed fields. Continue handling public Login,
GetAuthenticationInfo, credential validation, external providers and audit.
The rest of the backend matrix and frontend interoperability remain open.

### Identity provider storage after f55b2a3

Pushed f55b2a3 for email-code Login. Run 48939549601 reached release build.
The Rust IDP store and scoped login selection passed 42 comparisons with Go.
Descriptor regeneration, fmt, clippy, 371 tests, release and four regression
suites passed. See results.md and benchmarks/results/m2-idp-*.
Next implement discovery and the explicit browser field projection in
GetAuthenticationInfo. Public Connect Login, authentication plugins, audit,
frontend interoperability and remaining backend features are still open.

### GetAuthenticationInfo handler after cc97df3

Pushed cc97df3 for IDP metadata. CI 48939892526 reached release compilation.
The handler now projects browser-visible fields and discovers OIDC endpoints.
Compared 28 cases against the Go app. 27 matched and one abrupt TLS close
difference remains documented. Login regression 54 passed. Cargo gates passed
with 372 tests and two ignored. See results.md and decisions.md.
Next expose GetAuthenticationInfo via Connect using pinned v1 message contracts
and check binary, JSON and connect-web against Go. Continue external Login,
public Login, authenticated callers, audit and the remaining backend matrix.
No frontend changes. Migration remains active.

### Public GetAuthenticationInfo after 25f20f5

CI 48940233043 for 25f20f5 passed Cargo and IDP storage and reached credentials.
The Rust release server now handles Connect JSON/protobuf and both REST GET
bindings. The comparisons cover SaaS and self-hosted deployments, local TLS
issuers and real connect-web clients. 54 of 60 HTTP cases matched, plus all
16 web calls. Five diagnostic differences and one TLS difference remain.
See results.md and benchmarks/results/m2-auth-wire-* for gates and regressions.
Next extend the pinned v1 export for Login, verify request validation before
credential handling and preserve IDP branch precedence. External sign-in,
public Login, broader authentication middleware, UI and remaining backend
features are still open. Source and React/TypeScript remain unchanged.

### Connect Login after 0656682

Pushed 0656682 for public GetAuthenticationInfo. CI run 48940869869 reached
the MFA checks. Replaced the Login probe with the Rust release HTTP server.
All 79 Login comparisons and four real connect-web flows passed. Added
validation before authentication, optional caller resolution and audit
attribution. The Cargo gates passed with 373 tests and two ignored.
See results.md and m2-login-wire-* for regressions and known gaps.

Next handle POST /v1/auth/login and provider sign-in. The Go gateway uses
numeric error codes and typed validation details. Its internal gRPC hop changes
the audit user agent. Trace backend/server/grpc_routes.go, generated-go/v1
auth_service.pb.gw.go and backend/api/v1/auth_service_idp.go. Configured
provider operations currently return unimplemented. Continue migration of the
backend matrix. Neither checkout requires frontend changes for this milestone.

### Session REST after fcf67ff

Pushed fcf67ff for Connect Login. CI 48941447912 reached IDP storage checks.
POST /v1/auth/login, /v1/auth/refresh and /v1/auth/logout use the Rust session
handlers. REST info now also checks authorization header syntax. All 31 REST
scenarios passed with the recorded audit user-agent difference. Repeated
Connect Login, connect-web, GetAuthenticationInfo and Cargo gates. See
results.md and benchmarks/results/m2-auth-rest-*.

Pushed d2d1f1e for REST sessions. Run 48941973140 reached IDP storage checks.
OAuth2 Login and provider onboarding passed 22 loopback issuer comparisons,
including database faults. See results.md and benchmarks/results/oauth-login-*.
Next verify OIDC discovery, exchange, signed ID tokens, UserInfo fallback
and group changes, then LDAP and the remaining backend. Full migration is active.

Run 48941973140 passed on d2d1f1e. Pushed OAuth2 at a9fdc62.
OIDC Login now verifies ID tokens, merges subject-bound UserInfo and applies
group changes. All 33 loopback cases and the OAuth2 and local Login regression
suites passed with the differences recorded in results.md and decisions.md.
Next implement LDAP provider configuration, TLS, search and bind, with
provider-scoped PASSWORD lockout. Continue remaining backend services and
end-to-end checks. Full migration remains active.

Run 48943612749 passed on a9fdc62. Pushed OIDC at 829976a.
LDAP Login passed 28 local comparisons. Repeated local, OAuth2 and OIDC Login,
GetAuthenticationInfo and Cargo checks. See results.md and decisions.md.
Next port Signup including gates, password policy, workspace provisioning,
audit and web cookies. Other AuthService RPCs, wider Go backend functionality
and performance verification remain in scope.

Pushed LDAP at 2b19efd. The combined branch includes OIDC at 829976a.
Signup now serves Connect and POST /v1/auth/signup with shared Login cookies,
audit fallback and pinned validation. See results.md for 39 comparisons and
24 connect-web calls. The frontend remains unchanged.

Next trace protected auth middleware and SwitchWorkspace, including source
principal admission, MCP restrictions, MFA, target membership and session
changes. ExchangeToken and email delivery/reset RPCs are still open, as are
the other backend services and full performance work.

## SwitchWorkspace

Signup pushed at 219a976. SwitchWorkspace passed 100 Go comparisons and 64
connect-web calls across self-hosted and SaaS modes. See results.md for limits.
Next trace ExchangeToken and workload identity. Email delivery, password
reset, remaining backend services and performance verification remain open.

SwitchWorkspace committed at 57e137f. Workload identity audience and subject
policy passed 1,386 comparisons. Next verify signed workload tokens against
local keys before adding remote discovery, storage lookup, transport and audit.

Policy committed at 9955846. WorkloadToken verified against cached local
keys in 63 signed-token cases. Next implement HTTPS discovery and JWKS
caching, then connect ExchangeToken to metadata, token minting and audit.

Signed tokens pushed at 02e18e5. Signup CI run 48945335460 passed.
Implemented HTTPS key retrieval and a 15-minute JWKS cache. Local policy
and cache tests passed. Next exercise ExchangeToken over Connect and REST
including workspace attribution, disabled identities and redacted audit.

JWKS pushed at 5cde6ef. ExchangeToken now serves Connect and REST with
workspace audit and signed actor claims. Local checks passed 54 release
and 28 cached-key cases. Next implement ResetPassword using purpose-bound
verification codes, membership-based policy, password updates, session
revocation and lockout clearing. RequestPasswordReset and SendEmailLoginCode
still require mail and sender budgets. Other services and benchmarks remain.

ExchangeToken pushed at 3a2311b. ResetPassword passed 48 Connect and REST
comparisons with isolated PostgreSQL. Next implement the two remaining
AuthService mail RPCs, including SMTP delivery, audit admission, cooldown,
send budget and delivery failure cleanup. Full migration remains open.

ResetPassword pushed at bf7ba5f. RequestPasswordReset and SendEmailLoginCode
passed 66 local comparisons. All ten AuthService methods now have public
transport bindings. The aggregate feature remains implementing pending the
documented gaps. Frontend React and TypeScript remain unchanged.

Next trace ActuatorService.GetActuatorInfo, called by the frontend workspace
store after authentication. Cover membership, settings, license-derived
feature reporting, project selection, counts and sample state. Continue the
remaining backend inventory, authorization and performance gates.

Mail pushed at 18043e7. GetActuatorInfo passed 36 HA comparisons and eight
browser calls. The active sample manager and paid-plan gaps are listed in
results.md. Next tackle project listing, starting with the shared pagination
contract, filters, order, authorization and conversion. SearchProjects needs
separate permission filtering. Keep all other discovered services in scope.

GetActuatorInfo committed at dbdfd4f. The project read probe passed 48
comparisons after preserving runtime-specific malformed token diagnostics.
Next load predefined and workspace-specific role permissions, verify
bb.projects.list against Go, then expose the authorized RPC and REST route.
No public ProjectService route exists at this checkpoint.

CI run 48948649812 passed for 18043e7. Pushed dbdfd4f and 14ef97e.
ListProjects now serves Connect and REST. The 48 data checks, 38 IAM and
gateway cases and four browser calls include the explicitly reviewed
differences in results.md. Regression runs retained 36 actuator cases and
eight web calls, Login 79 Connect, 31 REST and 24 web calls, authentication
info 54 matches and six known differences. Next implement SearchProjects
with project grants after pagination and check empty pages with a token.

ListProjects committed at 5905106. SearchProjects passed 21 additional
comparisons and shares the existing Connect-Web checks. Next port GetProject
and BatchGetProjects, covering archived rows, workspace boundaries, mixed
grants, order, duplicates and empty batches. Other services remain open.

SearchProjects committed at 977c45d. GetProject and BatchGetProjects now
cover four project read methods with ListProjects and SearchProjects.
Next port CreateProject, including owner policy, classification defaults,
validation, audit redaction, duplicate requests and rollback.

GetProject and BatchGetProjects committed at 508bf90. CI run 48950137716
passed for 14ef97e. CreateProject passed 19 comparisons and four web calls.
Five of fifteen ProjectService methods have transport bindings. Next cover
UndeleteProject, update masks and SharePoint destination resolution, project
archive and purge with related resources, policies and webhook management.
The backend migration and full parity checks remain open.

Pushed the read commits 5905106, 977c45d and 508bf90, followed by
CreateProject at d0115bb. UndeleteProject brings public ProjectService
coverage to six of fifteen methods. Remaining project work includes
UpdateProject with field masks, permission checks for allow_missing,
SharePoint resolution, archive and purge, IAM policy reads and writes,
and four webhook operations. The remaining service, engine, job, full
frontend and performance gates are still open. See results.md for the
most recent full CI pass and local evidence.

UndeleteProject pushed at dc2e1d6. The SharePoint URL normalization dependency
for UpdateProject matched 60 offline cases. Next compare the Graph folder
lookup against a local synthetic transport, including missing drive IDs,
non-folder results, credential errors and retries. Verify allow_missing
requires both create and update permissions before enabling updates. No
live tenant access is needed for the differential fixtures.

SharePoint normalization pushed at fd63034. The Graph resolver passed 27
local transport scenarios. The next step is connecting it to UpdateProject
with workspace licensing, classification settings, field masks and both
ACL checks. The local Go oracle returned 404 before handler dispatch for a
missing target even with allow_missing enabled. Keep this behavior tested.

Graph resolution committed at b721e61. UpdateProject brings ProjectService
to seven methods with Connect and REST bindings. The API suite covers the
free-plan SharePoint gate. Paid end-to-end resolution and live uploads remain
open. Next cover archive, purge and batch deletion, including policy cleanup,
shared database reassignment, archived guards, transaction rollback and
audit entries for distinct parents.

### Project archive and purge

UpdateProject committed at fed54c0. Nine of fifteen ProjectService methods
now have Connect and REST handlers. DeleteProject and BatchDeleteProjects
cover ordinary project metadata. Managed sample cleanup remains open.
Next trace IAM policy read and write, including etags and CEL expressions,
then the four project webhook methods.

### Project IAM reads

Archive and purge committed at 6f633ce. GetIamPolicy brings coverage to
ten of fifteen project methods. CI passed fd63034 in run 48952434661.
The workflow now uses the reference checkout's go.sum for the Go cache
and builds one pinned reference executable for compatible test suites.
Overlay-based comparisons keep their own binaries. Next cover conditional
SetIamPolicy writes, role and expiration validation, audit deltas and
concurrent writes, followed by the four webhook methods.

### Project IAM writes

GetIamPolicy pushed at 94a8274. SetIamPolicy brings ProjectService to
eleven of fifteen RPCs. The remaining four are AddWebhook, UpdateWebhook,
RemoveWebhook and TestWebhook. Check the provider URL rules, URL redaction
in responses and audits, and local delivery fixtures before claiming parity.
The larger backend migration and full client integration remain in progress.

### Project webhook mutations

SetIamPolicy pushed at cd50605. AddWebhook, UpdateWebhook and RemoveWebhook
bring ProjectService to fourteen RPCs. Next compare TestWebhook delivery
payloads, stored URL resolution and sanitized failures against local fixtures.

### TestWebhook

Webhook mutations committed at 4ab28f2. All fifteen ProjectService methods
now have Connect and REST routes. The feature remains implementing pending
the sample manager lifecycle, complete CEL handling and live integration
coverage. Test notifications have separate local receipt evidence. General
event delivery and direct messages remain open. Continue tracing the next
workspace and project dependencies from the feature matrix.

### Workspace reads, branding and policy

TestWebhook committed at c0d29f2. GetWorkspace, ListWorkspaces,
GetIamPolicy and UpdateWorkspace cover four of eight WorkspaceService RPCs.
Continue with directory sync token rotation, workspace IAM replacement,
leave and deletion. Paid custom logo writes and real provider integrations
remain unverified.

### Workspace directory sync

Workspace reads and title updates landed in 80370ac. RotateDirectorySyncToken
brings WorkspaceService to five of eight routed methods. The paired suite
passed 20 comparisons and four browser calls, including a licensed logo
update. Live SCIM middleware and production licensing remain outside these
fixtures. Next work covers workspace IAM replacement, leave and deletion.

### Workspace IAM replacement

Token rotation committed at 18b4b1c. SetIamPolicy brings WorkspaceService to
six of eight routed methods. Evidence covers 64 comparisons, 16 browser
calls and local SMTP invitation delivery. Continue with LeaveWorkspace
and DeleteWorkspace, including refresh rotation or logout when membership
ends. External billing and live notification providers remain unverified.

### Leaving a workspace

Workspace IAM committed at 5c291f1. LeaveWorkspace brings the routed count
to seven of eight. Both modes passed 34 comparisons and eight browser
calls. DeleteWorkspace remains, including SaaS subscription lookup,
billing cancellation and the same post-membership session handling.
CI passed 80370ac. The 18b4b1c run was superseded by the IAM push.

### Workspace deletion

LeaveWorkspace landed at 0b18ed5. DeleteWorkspace brings the routed count
to eight of eight. The 22 release comparisons, four browser calls and
four loopback billing scenarios do not verify live Stripe. See decisions.md
for differences on ambiguous refunds. Next, cover RoleService from the
retained role store, including built-in ordering, workspace scoping and
allow_missing authorization. The full backend migration remains open.

### Workspace roles

DeleteWorkspace committed at 4517fba. Five RoleService methods now serve
the retained role store. All 90 comparisons and 16 browser calls passed.
Next, cover current user, direct lookup and ordered batch user reads,
then user listing and account management. External providers, migration,
engine and job support and end-to-end browser validation remain open.

### User lookup

RoleService reached c1472db and passed CI run 48961660653. GetCurrentUser,
GetUser and BatchGetUsers cover three of sixteen UserService methods.
Release comparisons passed 72 read cases, 24 Connect-Web calls and the
Login and SwitchWorkspace regressions. Continue ListUsers pagination,
CEL filters, project access checks and workspace membership visibility.

### User listing

The user lookup milestone is on the PR at a1630f9. ListUsers brings coverage
to four of sixteen UserService RPCs. All 94 paired cases and 24 Connect-Web
calls passed. Continue self-hosted delete and restore, SaaS restrictions,
admin and seat guards, audit redaction and the remaining account methods.
End-to-end browser validation, engines, metadata migration and jobs remain open.

### User deletion and restoration

ListUsers reached 245666e. DeleteUser and UndeleteUser bring UserService
to six of sixteen methods. The paired suite passed 42 cases and eight
Connect-Web calls. Continue CreateUser, updates, email references and
self-service credentials. Concurrent changes to different principals
are outside the tested preflight guards.

### Administrative user creation

Account state changes reached 5f4ecd5. CreateUser brings UserService
to seven of sixteen methods with 32 paired cases and four Connect-Web
calls. Continue UpdateUser field masks, self-service edits, admin reset,
session invalidation and allowMissing. Other services, metadata migrations,
SQL engines, jobs and full browser flows remain open.

### User updates

CreateUser reached 7060bad. UpdateUser now covers the eighth of sixteen
user methods. Continue UpdateEmail, including task lock order and rollback
of all references, then the self-service credential methods. UserService
remains in progress.

### User email changes

CI passed on 7060bad in run 48966384715. UpdateUser reached 50c3b2d.
UpdateEmail brings UserService to nine of sixteen methods. The paired
release suite passed 19 cases and eight Connect-Web calls. Continue
RequestReauthCode, ChangePassword and MFA enrollment and recovery.

### Reauthentication mail

UpdateEmail reached 3fe00eb. RequestReauthCode brings UserService to ten
of sixteen methods. Local SMTP tests passed 18 cases and four Connect-Web
calls with the existing upstream error text difference. Continue ChangePassword
and the remaining five MFA and recovery methods.

### Self-service password changes

RequestReauthCode reached 5538e09. ChangePassword brings UserService to
eleven of sixteen methods with 41 release comparisons and four Connect-Web
calls. Continue pending MFA enrollment, verification, conditional promotion,
recovery replacement and disablement.

### Two-factor setup and recovery

ChangePassword reached 0bbc7d2. All 16 UserService methods now have Rust
routes. The five factor methods passed 104 paired checks and 16 Connect-Web
calls. The REST decoder now accepts timestamp strings for pending versions.
Full browser testing remains open. Continue ServiceAccountService and the
remaining backend inventory. CI run 48966384715 passed for 7060bad.

### Service account administration

UserService MFA reached a636078. All six ServiceAccountService RPCs now
have Connect and REST bindings. The first differential caught missing
HTTP registration with a 405. After registration, 82 release cases and
48 Connect-Web calls passed. Continue WorkloadIdentityService including
config validation and project archival rules. Browser workflows, live
providers and the wider backend inventory remain open.

### Workload identity administration

ServiceAccountService reached d26e78e. All six WorkloadIdentityService
methods are routed. A differential exposed incorrect audit parent
selection for projects/- and passed after the workspace fallback was
applied to both machine account services. Continue GroupService read
permissions, batch error mapping, filtering and licensed mutations.

### Group reads

Workload identity administration reached bfdc5b8. GetGroup, BatchGetGroups
and ListGroups passed 72 paired checks and 24 Connect-Web calls. Next
cover group mutations, owner permissions, external groups, licensing and
transactional rewrites of saved query grants.

### Group mutations

Group reads reached a4cca63. CreateGroup, UpdateGroup and DeleteGroup
passed 33 paired cases and 12 Connect-Web calls. The full service now has
six routes. Continue IdentityProviderService, starting with scoped reads
and redaction. Overall migration remains in progress.

### Identity provider reads

Group mutations reached 175c83e. GetIdentityProvider and ListIdentityProviders
passed 44 release comparisons and 16 Connect-Web calls. Continue provider
writes and connection testing. The separate sign-in information fixture
still records six reviewed differences.

### Identity provider writes

Provider reads reached 1086c53. CreateIdentityProvider, UpdateIdentityProvider
and DeleteIdentityProvider passed 42 paired cases and 12 client calls.
TestIdentityProvider remains open. No external providers were contacted.

### Identity provider connection tests

After provider writes at d87c7f1, TestIdentityProvider passed 15 paired
cases and four Connect-Web calls. All six RPCs now have fixture coverage.
Live providers and browser workflows remain unverified. Next compare
SheetService writes, project-scoped access and full versus preview reads.

### SheetService

Identity provider tests reached 5ecbd67. All three sheet RPCs passed 32
paired release cases and 12 Connect-Web calls. CI run 48987117437 for the
preceding commit was still running during verification. The next slice is
QueryHistoryService, including private reads, workspace scope and filtering.
Browser workflows, database engines, jobs and other services remain open.

### QueryHistoryService

SheetService reached baf0064. Added creator-only GetQueryHistory and
SearchQueryHistories plus IAM-gated ListQueryHistories. Shared exact
resource path parsing with sheets. Continue with audit search, including
retention and pagination while the search itself produces audit events.

### Audit search

QueryHistoryService reached 856e3b8. SearchAuditLogs has paired tests
for free, TEAM and ENTERPRISE configurations. Continue with export
formats, page tokens and audit redaction. The previous CI run for
856e3b8 was still running during local checks.

### Audit export

Search reached 70469d8. CSV, JSON and XLSX export covered 45 paired
cases and 24 Connect-Web calls. AuditLogService now has fixtures for
both RPCs. Next trace saved query access for creators, object grants,
groups and project-wide permissions.

### Saved query access

Audit export reached bb066aa. Added creator, group, object binding and
project-wide checks for GetSavedQuery, GetSavedQueryPolicy and
UpdateSavedQueryStar. Continue with policy replacement under concurrent
edits, then the remaining saved query operations. The full backend
migration and React client acceptance remain open.

### Saved query policy replacement

Reads and stars reached 151c090. Added SetSavedQueryPolicy, including
etag conflict handling, hidden authorization failures and rollback.
Next cover personal folder moves and deletion with dependent stars.

### Saved query folders and deletion

Policy replacement reached 5d9363b. Added MoveMySavedQueries and
DeleteSavedQuery, including rollback and per-principal star cleanup.
Next cover ListSavedQueries, discovery, creation and updates.

### Saved query governance reads

Folder moves and deletion reached ee8eefd. Added ListSavedQueries for
project and workspace scope. SearchSavedQueries, SearchSavedQueryFolders,
CreateSavedQuery and UpdateSavedQuery remain open.

### Saved query discovery

ListSavedQueries reached a1230b5. Added SearchSavedQueries and
SearchSavedQueryFolders. Next cover creation and masked edits, including
database references, audit omission of query text and full responses.

### Saved query creation and edits

Discovery reached 46861a2. Added CreateSavedQuery and UpdateSavedQuery.
All eleven SavedQueryService methods have Rust routes. Keep this service
in implementing status pending broader compatibility and frontend
verification. The next source trace covers CelService batch conversion.

### CEL batch conversion

Saved query writes reached e9afff4 and CI run 48993600897 passed.
Added BatchParse and BatchDeparse over Connect and REST. Extended
malformed input diagnostics, optional syntax and full React workflows
remain open. Next trace ReviewConfigService and its stored rules.

### SQL review configuration reads

CEL batch conversion reached aa1da03. Added GetReviewConfig and
ListReviewConfigs. Next cover rule validation, create, masked update,
allow_missing and removing tag references on delete.

### SQL review configuration writes

Reads reached b5404ec. Added the three write methods and tests of rule
payloads, masks, workspace permissions, audit metadata and tag cleanup.
ReviewConfigService remains in implementing status. Rule execution in
SQL review and full frontend verification are separate remaining work.
Next trace OrgPolicyService reads and defaults.

### Organization policy reads

SQL review configuration writes reached 673879f. Added GetPolicy and
ListPolicies across workspaces, projects and environments. The remaining
policy methods are CreatePolicy, UpdatePolicy and DeletePolicy. MCP
delegation and frontend verification remain separate work.

### M2 Organization policy deletion

After d977571, DeletePolicy covers Connect and HTTP DELETE at workspace,
project and environment scope. It checks the stored row even for a policy
that has an effective default. Audit search now reads Go's bare
PermissionDeniedDetail names. The release comparison passed 20 cases and
four Connect-Web calls. CreatePolicy and UpdatePolicy are next. This leaves
organization policy writes, MCP delegation and browser integration open.

### M2 Organization policy creation and updates

After 6cd2ef0, the five OrgPolicyService methods have Rust handlers.
CreatePolicy and UpdatePolicy passed 60 cases and eight Connect-Web calls.
The feature remains implementing pending broader CEL diagnostics, MCP and
frontend verification. Next is DatabaseGroupService, including CEL matching
against effective environments, database labels and project-owned instances.

### M2 Database groups

After b9bd1ac, all five DatabaseGroupService RPCs are wired for Connect
and REST. The group suite passed 38 comparisons and eight web calls.
DatabaseCatalogService is next. Broader database, instance and engine
integration, jobs, MCP and React workflows remain open.

### M2 Database catalogs

After d68bff5, GetDatabaseCatalog and UpdateDatabaseCatalog passed
32 comparisons and eight Connect-Web calls, including rollback on a
fixture trigger failure. A deleted instance can still expose a read-only
catalog. An archived project owning an instance prevents resolution.
Instance role projection and database changelogs are next.

### M2 Instance roles and changelogs

After f671647, ListInstanceRoles, GetChangelog and ListChangelogs passed
56 release comparisons and 16 Connect-Web calls. Catalog regression tests
also passed after extracting database scope resolution. RevisionService
is next. Live database synchronization, other services, jobs, MCP and
the complete browser workflow remain open.

### M2 Revision history

After c61f45c, all four RevisionService methods passed 36 release
comparisons and 16 Connect-Web calls. Next are release reads, categories
and lifecycle changes. Engine checks, jobs, MCP, other APIs and the
full React workflow remain open.

### M2 Release reads, creation and state changes

After 5631cb3, seven ReleaseService methods passed 45 release comparisons
and 28 Connect-Web calls. This includes the source UpdateRelease rejection.
CheckRelease still needs engine-specific SQL analysis, issue risk and VCS
user tracking. Access grant reads are next. Jobs, other APIs, database
connectors, MCP and browser validation remain open.

### M2 Access grant reads, activation and revocation

After 8726cd4, five access grant methods passed 67 Go/Rust comparisons
and 20 Connect-Web calls. CreateAccessGrant still depends on engine
read-only checks, issue creation and approval evaluation. Next are
subscription reads, VCS user export and self-hosted license updates.
The remaining backend, MCP and browser workflows are open.

### M2 Subscription reads, VCS export and self-hosted license replacement

After b71180c, GetSubscription, ExportVCSProviderUsers and UploadLicense
passed 40 comparisons and 12 Connect-Web calls. SettingService reads are
next. SaaS trials and purchases, remaining APIs, engines, jobs, MCP and
React end-to-end validation remain open.

### M2 Setting reads and SMTP testing

After de7f00b, ListSettings, GetSetting and TestEmailSetting passed 37
comparisons and 12 web calls. Next is UpdateSetting, starting with
masked MCP, AI, email and SharePoint changes. Other APIs, database
engines, workers, MCP sessions and browser validation remain open.

After 049ab9e, masked UpdateSetting for MCP, AI, SMTP and SharePoint
passed 47 comparisons and four Connect-Web calls. CI run 49010387097
was in progress for 049ab9e. Next are environments and classification.
Other setting variants, SaaS behavior, MCP sessions, browser workflows,
workers, engines and additional APIs remain open.

After 1b0d2d6, UpdateSetting handles environments and data classification.
The 34 paired cases include two documented differences in assignment
cleanup during previews. Both Rust rollback checks passed. CI run
49011286294 for 1b0d2d6 was still running at the local release check.
Next is workspace profile editing. Other settings, services, SQL engines,
background jobs and browser coverage remain open.

After 0250b86, workspace profile editing passed 68 cases on Free and
Enterprise, including concurrent edits and typed before-images. CI run
49012024446 for 0250b86 was in progress during local verification. Next
are semantic types and workspace approval rules. APP_IM, runtime logging
hooks, SaaS, MCP, other services, SQL engines, jobs and browser coverage
remain open.

After 7ca3c42, semantic types and approval rule writes passed 47 cases
and eight web calls. CI run 49012991493 for 7ca3c42 was in progress.
Next is APP_IM using loopback validation. MCP confirmation, exact CEL
diagnostics, other APIs, workers, database engines and browser workflows
remain open.

After b9279f9, APP_IM writes passed 37 cases covering six providers.
CI run 49013729184 for b9279f9 was still running. All ten public setting
types now have Rust write paths. External provider behavior, runtime
hooks, SaaS, MCP, browser validation and broader backend parity remain
open. Next is AIService.Chat with local provider fixtures.

After e0fea65, AIService.Chat passed 44 differential cases and four
Connect-Web calls with loopback providers. CI 49014563048 for e0fea65
was still running at the project webhook suite. Next are GetDatabase
and BatchGetDatabases. Live AI integrations, browser workflows, SaaS,
MCP, workers, engines and the rest of the API remain open.

After 46474ff, GetDatabase and BatchGetDatabases passed 43 release
cases and eight web calls. CI 49014563048 was cancelled on the AI
push. Run 49016092801 was still verifying projects. ListDatabases
and SearchDatabases passed the first debug comparison and need
release verification. Database writes, synchronization, schema APIs
and the broader backend remain in progress.

After eafc29e, ListDatabases and SearchDatabases passed 58 release
cases and eight Connect-Web calls. CI 49016092801 was cancelled on
the next push. CI 49017925524 reached MFA. Next are database updates
and persisted schema reads. Live synchronization, metadata conversion,
schema diffs, engine integration and other backend work remain open.

After 052fa8a, database writes and stored schema reads passed 49
paired release cases, 12 web calls, rollback checks and a Rust-only
ownership race. Run 49017925524 was cancelled and 49018901547 was
still running. Metadata comparison passed 31 debug cases and needs
release checks. Next are instance reads. Live synchronization,
SDL, diffs, engine drivers and the rest of the backend remain open.

### Stored metadata and instance reads

GetDatabaseMetadata, GetInstance and ListInstances passed release
verification with 98 cases including two reviewed host and port SQL
differences and 12 web calls. Live engine sync remains open. Run
49018901547 was cancelled and 49019935710 is running for 4481aa8.
Next verify instance archive, restore and purge under quota contention.

### Instance lifecycle

DeleteInstance and UndeleteInstance passed paired release checks for
workspace and project scope, archive, force, restore, purge rollback and
quota contention. Live sample management remains open. CI cancelled
49019935710 after the metadata push and started 49022160810 for 3e9e608.
Next verify direct creation, implicit creation and masked batch updates.

### Direct and implicit instance creation and updates

CreateInstance, UpdateInstance and BatchUpdateInstances passed 93 paired
release cases and 16 web calls. Coverage includes separate IAM handling
for default projects, basic PostgreSQL and MySQL password sources, rollback,
partial batches and quota races. CI cancelled 49022160810 after the
lifecycle push. Run 49022786978 was still running for 3a4996e. Next
complete the data source API checks and PostgreSQL preview fixtures.

### Instance data sources

AddDataSource, RemoveDataSource and UpdateDataSource passed 50 cases
and 12 web calls. Run 49022786978 was cancelled after f4bd8bb and
49024840403 reached revision verification. Next record PostgreSQL
preview and validateOnly checks, then verified TLS.

### PostgreSQL preview

ListInstanceDatabase and PostgreSQL validation on literal loopback
addresses passed 21 cases and eight web calls. Go skips successful
validateOnly audit entries and retains failures. The preview driver
does not synchronize schemas. Next record the verified TLS checks.

### Verified TLS

PostgreSQL TLS with verified certificates passed six paired cases,
four web calls and 164 regression cases. Only loopback targets were
used. Continue with connection failure metadata, client certificate
support and the remaining engine and backend methods.

### PostgreSQL client authentication

CI 49024840403 passed for f4bd8bb. Pushed d8ca2c6, 54fe520 and 351e121
together and started run 49028500524. Verified certificate pairs for
full inputs and distinguished connection failures with the Go server
on disposable loopback targets. Passed 18 paired cases, eight web calls
and 164 regressions. The next checks cover partial certificate updates
and thread reads in IssueService. Sync and remaining engines are open.

### Masked TLS rotation

Verified UpdateDataSource with retained and replaced certificates
and keys. All 30 paired TLS cases, eight web calls and 164 regressions
passed. CI 49028500524 is running for 351e121. Next verify IssueService
comment and review status reads. Initial instance sync is still pending.

### Issue comment reads

GetIssueComment and ListIssueComments passed 38 paired cases and eight
web calls on release binaries. Added CI coverage and retained React and
TypeScript unchanged. Next verify GetReviewRun and port comment writes.

### Review status

GetReviewRun passed 15 paired cases and four web calls. CI 49028500524
for 351e121 is still running. Comment creation and updates, triggering
reviews, the review worker and other issue methods remain open.

### Issue comment creation

CI 49028500524 passed for 351e121. Pushed through 2eb76a5 and started
run 49031985953. CreateIssueComment passed 35 paired cases and four
web calls. Next verify masked edits and issue reads. Resolution with
a linked plan still requires a rollout worker.

### Issue comment updates

Verified text edits, state changes without a plan and allowMissing.
The differential caught ambiguous NULL bindings and audit severity for
denied creation. Fixed both and passed 30 paired cases and four web
calls. Plan resolution remains pending. Next verify GetIssue, ListIssues
and SearchIssues. CI 49031985953 is running for 2eb76a5.

### Issue lookup

GetIssue passed 19 paired comparisons, four web calls and 118 regression
cases on release. Next verify list and search filters, approval role
resolution and metadata edits. Other issue transitions remain open.

### Issue lists and search

ListIssues and SearchIssues passed 60 comparisons and eight web calls
on release. Complex text segmentation remains open. Continue metadata
edits, draft allocation and the SQL review lifecycle.

### Issue metadata updates

UpdateIssue passed 25 comparisons, four web calls and a draft conflict
check. Submission and approval resets remain pending. Continue with
draft creation and plan reads.

### Draft issue creation

CreateIssue and UpdateIssue allowMissing passed 18 paired cases, four web
calls and three contention comparisons. Drafts requiring automatic SQL
review are deferred until the review worker is available. Continue plan
reads and the review lifecycle.

### Plan lookup

GetPlan passed 15 paired cases and four web calls. Continue with
ListPlans, detailed check reports, cancellation and metadata edits.
Plan creation, SQL changes and scheduled checks remain pending.

### 2026-12-13 recovery

CI run 49031985953 passed for 2eb76a5. Pushed the seven verified local
commits through 25b3c5f to PR #1, including 39226d5 (issue metadata) and
7350f1a (draft allocation). CI run 49047767174 started for 25b3c5f.
The interruption left ListPlans and GetPlanCheckRun release builds
unfinished. Their separate workspace test logs each show 407 passed
and five ignored. Resume sequentially with Cargo jobs=1 and run heavy
commands via /home/longhn0710/.local/bin/orca-build on this host.
React/TypeScript remains unchanged.

### Plan listing

ListPlans passed 47 comparisons, four web calls and all nine release
regression suites. The next release gate covers GetPlanCheckRun. Then
verify cancellation, linked draft edits and plan creation. SQL review
workers, restart recovery and rollout execution remain open.

### Plan check reports

GetPlanCheckRun passed 17 paired cases and four web calls. Both
interrupted release builds have now passed sequentially. Continue with
CancelPlanCheckRun, UpdatePlan, CreatePlan and the plan check scheduler.
The last pushed commit is 25b3c5f while its CI runs.

### Plan check cancellation

CI 49047767174 passed for 25b3c5f. Local listing (cf86ea0), check
report reads (0372710) and cancellation passed their sequential release
gates. Cancellation passed 14 paired cases and four web calls including
the stale version race and replica notification checks. Next verify the
shared CreatePlan and UpdatePlan paths. Local worker execution, signal
handling, recovery and submitted issue approval resets remain pending.

### Plan creation and versioned edits

523cc24 was pushed with plan listing and check reads. CI 49051688908
is running. Local release verification of CreatePlan and UpdatePlan
passed 74 paired cases and 12 web calls plus 333 regression cases and
56 web calls. See results.md for the separate SQL scheduling divergence.
Continue with rollout and task history reads. Check workers, replica
signal consumption and approval resets for submitted spec edits remain
open.

### Rollout, task run and log reads

CI 49051688908 passed for 523cc24. Plan writes were pushed as d2164eb
and CI 49055194742 started. GetRollout, ListRollouts, GetTaskRun,
ListTaskRuns and GetTaskRunLog passed 89 paired release cases and 20
web calls, with 407 regression cases and 68 web calls. Next cover
BatchCancelTaskRuns, including environment policy, worker signals and
concurrent completion. Other rollout actions, execution workers,
session reads and rollback preview remain open.

### Task cancellation and skips

Rollout reads are committed in 1eef013. BatchCancelTaskRuns and
BatchSkipTasks passed 45 paired release cases and eight web calls,
plus 496 regression cases and 88 web calls. CI 49055194742 remains
in progress on d2164eb. Next verify RunPlanChecks and versioned queue
writes for direct SQL targets. Worker execution and external webhook
delivery remain pending.

### Direct SQL plan check queue

CI 49055194742 passed on d2164eb. Rollout reads and actions were pushed
through c09fb4b and CI 49058567494 started. The direct SQL queue passed
59 paired release cases and eight web calls plus 502 regression cases
and 92 web calls. RunPlanChecks and plan writes now persist AVAILABLE
checks for direct SQL targets. Continue with database group membership
and worker execution. No background Rust worker consumes these rows yet.

### Database group queue eligibility

Direct SQL queue insertion is committed in 07d7719. Group expansion
passed 66 paired release cases and eight web calls plus 540 regression
cases and 100 web calls. Continue with plan check workers, including
sampling, SQL analysis, replica cancellation and recovery. CI 49058567494
is running on c09fb4b.

### First plan check worker outcomes

CI 49058567494 passed for c09fb4b. Both queue commits are pushed through
2ee49c6 and CI 49061937944 started. The polling worker passed 13 paired
release cases and four web calls, plus 568 regression cases and 100 web
calls. Next cover existing sheets and target resolution. SQL analysis,
approval handoff, local worker interruption and recovery remain open.

### Plan check target and sheet reports

CI 49061937944 passed on 2ee49c6. The worker now resolves existing sheet
sizes and targets and persists reports for the covered errors. The release
comparison passed 12 cases and four web calls plus 581 regression cases
and 104 web calls. Next verify gh-ost directives at enqueue and execution.
Ordinary SQL analysis and approval handoff remain open.

### gh-ost directives on change sheets

Worker and report commits are pushed through ba310aa. CI 49065624404
is running. Release comparisons passed 15 directive cases and four web
calls plus 593 regression cases and 108 web calls. Malformed directives
can leave a saved edit with its previous check intact. Next implement
local worker wakeup. Live migration checks, general SQL analysis,
approval handoff and recovery remain open.

### Local plan check wakeup

CI 49065624404 passed on ba310aa. The release worker passed 12 paired
wakeup cases and four web calls plus 608 regression cases and 112 web
calls. Creation, retry and spec updates now signal the worker after
enqueue. Other replicas still poll. Next examine worker recovery and
approval handoff. SQL analysis and live execution remain incomplete.

### Replica heartbeats and abandoned runs

Directive and wakeup commits are pushed through 554a650 with CI
49068968694 in progress. The release comparison passed 33 recovery cases
and four web calls. Another 24 suites passed 620 cases and 116 web calls.
Actuator and Login also passed. Next cover startup and hourly retention.
Approval handoff, general SQL analysis, task execution and ownership
registration by the remaining runners are still pending.

### Metadata retention

CI 49068968694 passed on 554a650. Startup retention passed 14 paired
release cases, followed by 653 cases and 120 web calls in 25 regression
suites plus Actuator and Login. The hourly path shares the startup
retention function. A full hourly interval has not been observed.
Next trace approval evaluation for submitted issues after plan checks,
including stale versions and explicit draft exclusion. SQL analysis,
task execution and other backend runners remain incomplete.

### Post-commit approval finding

CI 49072825061 is running on 07b4587. Completed plan checks now feed a
bounded consumer for submitted database issues. The unlicensed path
passed 16 release cases and four web calls, including locked concurrent
edits. Another 26 suites passed 667 cases and 120 web calls. Actuator
and Login also passed. Next evaluate licensed CEL templates and share
the replica-count cache. Rollout creation and SQL analysis remain open.

### Licensed approval rules and replica cache

The test-key server passed 12 paired rule cases and four web calls.
The release build passed the unlicensed finding and replica tests plus
the wider regression set. Source rules precede project fallback and the
worker shares the cached replica count with Actuator. Findings needing
SQL classification, database group expansion or release resolution
still need work. Next verify explicit rollout creation under the same
review lock and preserve distinct omitted and empty targets.

### Explicit change rollout creation

CI 49072825061 passed on 07b4587. Both approval commits are pushed
through 195c9b8 with CI 49077388418 running. Explicit CreateRollout
passed 41 paired cases and four web calls. The pinned implementation
creates all stages for both omitted and empty targets. A nonmatching
named environment creates none. Next cover BatchRunTasks. Release-backed
and creation specs, automatic rollout after approval and task execution
remain open.

CI 49077388418 timed out on the first CreatePlan worker observation.
The original timeout did not identify the server. Isolated each server's
four-completion window and added backend, check status, transition count
and live heartbeat diagnostics on timeout. The unchanged 6c0f4dc release
passed all 12 pairs and four Connect-web reads with identical evidence.
The original timeout's cause is unconfirmed.

2026-12-13. Pushed 6c0f4dc and 1f4b239. CI 49080156568 started on
1f4b239. BatchRunTasks passed 37 paired debug cases and four Connect-Web
calls including retry contention, rollback and timestamp truncation.
The release comparison matched these results. All 28 related suites,
Actuator, Login and approval settings passed. CI 49080156568 passed
the previously failing plan wakeup step and the new rollout creation
checks. Next cover creation sheets and PENDING to AVAILABLE scheduling.
Release planning, task execution, session reads and rollback previews
remain incomplete.

BatchRunTasks is committed at fdf3160. Database creation and the pending
scheduler passed 33 paired debug cases and 60 paired run snapshots across
six phases, with eight Connect-Web calls. The latter includes a held
scheduler lock, release serialization across plans and four successive
wakeups per server. The same checks passed on release.

CI 49080156568 passed on 1f4b239. Pushed fdf3160, CI 49083631669
is running. All 30 regression suites plus Actuator, Login and approval
settings passed with the pending scheduler. Next cover release-backed
rollout planning and revision snapshots. Executor and driver parity,
automatic rollout after approval and HA failure handling remain open.

Database creation and admission scheduler committed at 031eebb.
Release-backed rollouts passed 16 debug comparisons and four Connect-Web
calls, including repeated creation after later revisions. Release checks
passed, including 34 regression suites. Next connect successful approval
finding to rollout creation.

### Automatic rollout after approval

Restored the nine files from the bde4ac3 handoff and verified their hashes.
Added locked review revalidation and ordered review result locking. Release
comparisons passed for automatic change rollouts, including stale review
replacement, open threads, task admission and the replica heartbeat.
CI 49083631669 passed on fdf3160. CI 49087532651 on bde4ac3 was still
running at local verification. Next implement IssueService.RunReview and
independent claims of queued reviews, including superseded attempts.

### Manual review and worker ownership

CI 49087532651 passed for bde4ac3. Automatic rollout was pushed as
21ab495 and CI 49092970861 started on PR #1. RunReview and the independent
review worker passed 19 paired release cases, four Connect-Web calls and
36 workflow regression suites. The worker handles empty reviews and leaves
targets requiring real evaluators queued. Next verify the HA grace period,
task claims and pre-execution drift. Driver execution remains open.

### Replica grace and task target drift

Automatic rollout CI 49092970861 passed for 21ab495. Pushed d36b010
for manual reviews. Local release checks passed for task target drift
and the ten-minute replica grace period, followed by all 37 workflow
regressions. Valid migrations still require real executors. Next expose
live PostgreSQL task session activity and check both sides of a lock chain.

### Live PostgreSQL task sessions

Local f718712 covers replica grace and target drift. PR #1 CI 49098155379
for d36b010 was still running when task session verification finished.
GetTaskRunSession passed 13 paired release cases, four web calls and
40 workflow regressions. The shared-instance application name ambiguity
and CockroachDB remain open. Next check rollback previews against the
pinned PostgreSQL generator and execute each preview on isolated data.

### PostgreSQL rollback previews

CI 49098155379 passed on d36b010. Pushed f718712 for replica grace
and target drift. Its CI 49102397512 was still running at verification.
Local 5aec0b8 covers PostgreSQL task sessions. Rollback previews passed
24 paired release cases, four web calls and 41 workflow regressions.
The current generator is limited to single simple PostgreSQL writes.
Next compare task executor failures before SQL execution, including
baseline sync and missing inputs on databases with a changelog.

### PostgreSQL migration prerequisites

CI 49102397512 succeeded for f718712. Pushed 5aec0b8 for live sessions.
Local dc4ea78 covers simple rollback previews. The first migration
executor checks passed seven release cases and 42 workflow regressions.
A cancellation after start prevented both the failure update and its
notification claim. Next verify managed transactions, changelog writes,
driver logs, cancellation and recovery with isolated PostgreSQL targets.

### First managed PostgreSQL transactions

CI 49108927020 was running on 5aec0b8 at local verification. Local
dc4ea78 covers previews and 8e116f4 covers prerequisite failures.
Transactional execution passed three paired cases, two Rust guards,
two real restart cases and 43 workflow regressions. Execution is limited
to schema-qualified integer UPDATEs with prior history and no retry,
tenant or backup settings. A stale attempt can fail after a successful
target commit. Reconciliation, baseline creation, general SQL, additional
drivers and full workload benchmarks remain open.

### Task read pilot and request-local principal resolution

CI 49108927020 passed on 5aec0b8. Pushed dc4ea78. Local commits
8e116f4 and 8d21ba4 cover migration prerequisites and the first managed
transactions. The GetTaskRun pilot measured median Rust throughput
of 781 requests/s after optimization, up from 367 on 8d21ba4.
The real store principal probe and 53 regression suites passed.
Broader workload benchmarks and coverage of other SQL operations remain open.

### PostgreSQL retries and additional DML

Local checks passed for five transaction and retry cases and 53
regression suites on top of 4d67e75. The worker now accepts an explicit
column list with one integer tuple for INSERT and a single integer
predicate for DELETE. Lock timeout retries replay the rolled-back
transaction. General SQL and retry policies for other drivers remain
open. Next cover SQL Review V2 when schema metadata is unavailable.

### Missing schema during review

CI 49117185853 passed on dc4ea78. Pushed 8e116f4 and observed CI
49123861988. Missing schema review failures passed five release cases
and 54 regression suites. Existing findings remain open. SQL analysis
for synchronized databases remains pending. Next wake the automatic
rollout worker when resolving a thread on an issue linked to a plan.

### Rollout after thread resolution

On top of cd272ac, resolving a linked thread requests another rollout
check. The last open thread blocks creation until resolved. Repeating
resolution leaves a single task. Both release verifiers and 53 other
suites passed locally. CI 49123861988 on 8e116f4 was still running.
Next start SQL Review V2 on creation of a draft with SQL targets.

### Draft review after commit

CI 49123861988 passed on 8e116f4. Pushed 8d21ba4 and observed run
49131665672. On top of a045c78, new draft issues with SQL targets
now request review. Local release checks passed including concurrent
creation and failure to insert the review. Next cover UpdateIssue
submission and its interaction with approval checks.

### Submission of database change drafts

CI 49131665672 passed on 8d21ba4. Pushed 4d67e75 and confirmed CI
49137582605. On top of d15000e, UpdateIssue submits change drafts
with completed checks in projects without webhooks. The new cases
exercise stale checks, required SQL review, concurrent label edits,
approval, review completion and automatic rollout. Next cover database
creation and terminal checks when enforcement is off.

### Draft submission with optional checks

On top of 8bd3d1c, approval evaluation accepts create database drafts
without checks and change drafts with current failed or canceled checks
if review enforcement is off. The automatic rollout still requires a
successful check. CI 49137582605 on 4d67e75 was in progress. Next
expand the scoped PostgreSQL task executor.

### PostgreSQL literal writes

CI 49137582605 passed on 4d67e75. Pushed 3562ee3 and confirmed CI
49146073150. On top of 50d62d5 the PostgreSQL worker accepts multiple
literal rows, multiple assignments and compound equality predicates.
Next compare transactional isolation directives and sheet log offsets.

### PostgreSQL transaction isolation

On top of ab575a3, honor transaction isolation directives for the
three PostgreSQL levels offered by the frontend. Keep original sheet
offsets. All local gates passed. Next cover explicit autocommit and
the effect of an error after a committed statement.

### PostgreSQL autocommit

CI 49146073150 passed on 3562ee3. Pushed cd272ac and observed run
49153274652. On top of 2a59ae4, explicit autocommit now preserves
partial commits and supports single-statement lock timeout retries.
Multi-command autocommit with retries remains unsupported. Next
compare ReviewRun failures when direct database targets no longer exist.

### Review target failures

On top of f4dd10e the review worker reports supported direct target
resolution errors alongside missing schema metadata. All local gates
passed. CI 49153274652 was still running on cd272ac. Next requeue
review on edits to draft SQL specs.

### Draft SQL review replacement

CI 49153274652 passed on cd272ac. Pushed a045c78 and confirmed run
49160121251. On top of 50097f7, a targeted draft SQL edit requests
review before notifying the plan check worker. Title-only edits leave
the slot intact. Next invalidate approval on submitted SQL edits.

### Reset submitted approvals with checked plan edits

CI 49160121251 passed on a045c78. Pushed d15000e and confirmed run
49167758857. On top of fa4c207, checked spec edits now replace the
old issue approval inside the plan transaction. Next re-evaluate
label changes and edits that remove the last check target.

### Recheck submitted changes after label edits and target removal

Local gates passed on top of 9a486db. Label edits now invalidate
submitted findings and queue reevaluation. Removing the last target
also replaces the previous review. CI 49167758857 for d15000e was
running task HA at verification time. The creator-only approval retry
RPC is next. License-specific workflows and grant activation remain open.

### Creator retry for submitted database changes

CI 49167758857 passed on d15000e. Pushed 8bd3d1c and confirmed
49175866202 on that SHA. Local gates passed on top of 1112ba4 for
RetryIssueApproval. Grant activation, notification delivery and
complete licensed evaluator parity remain open. Next check the
independent review worker after it resolves the last finding.

### Independent review completion

Local gates passed on top of 1f05c46 for post-commit rollout requests.
CI 49175866202 is still running on 8bd3d1c. Next compare available
review slots that carry an older approval version and contention
on closed historical findings.

### Submitted changes through approval retry and review completion

CI 49175866202 passed for 8bd3d1c. The next integration includes
submitted issue and plan edits, creator approval retry, automatic
rollout checks, review completion, direct target errors and the
previously queued PostgreSQL executor commits. Local checks passed.
Full CI for this combined revision is pending. Next integrate the
PostgreSQL literal, command boundary and crash recovery workflow.

### PostgreSQL literal execution and restart boundaries

The combined review checkpoint cea0730 is on PR 1 with CI 49186521568
in progress. Local PostgreSQL changes on that base passed the affected
checks. Full regression for the new revision is pending publication
and CI. The next workflow expands PreviewTaskRunRollback to select
multiple writes from a backed-up range. Frontend sources are unchanged.

### Backup range preview on PostgreSQL

Local affected release checks passed on top of 65ce397. Both this
preview and execution are pending full CI. The preceding 49186521568
run is for cea0730. Next verify independent PostgreSQL task claims,
cancellation and restart with more than one blocked session.

### Concurrent PostgreSQL execution, cancellation and recovery

[Run 49186521568](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49186521568)
passed on cea0730 in 64m40s. On top of 65ce397 and 2b11c06 the
PostgreSQL worker now handles two independent attempts per replica.
The affected release suites passed. Full CI for these three changes
is pending. Next compare SQL editor history across both RPC service
names and independent review completion during a replica restart.

### Query history during SQL editor upgrades

Pushed 65ce397, 2b11c06 and 8b28b56 together. CI 49194383280 is
running on 8b28b56. Local checks passed for Get, Search and List
on both service names with unchanged frontend sources. Full regression
on this new revision is pending. Next exercise review transactions
during contention, failure of the completion event and worker restart.

### Review execution under contention and restart

[Run 49194383280](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49194383280)
on 8b28b56 was manually canceled during provider writes after
19m24s. The last full success is cea0730. The next combined revision
includes the three PostgreSQL commits, history upgrade e42c537 and
the independent review worker changes. All passed affected local
checks. Full regression remains pending. Next exercise PostgreSQL
deferred constraints, commit errors and lock retries.

### PostgreSQL deferred constraints

Pushed e42c537 and aff1a51. Run 49198793868 is in progress on aff1a51.
Ten affected suites passed locally for the next executor changes.
Full regression is pending. Next follow a final approval through
automatic rollout to cancellation of a blocked PostgreSQL command.

### Database issue decisions and running task cancellation

ApproveIssue, RejectIssue, RequestIssue and BatchUpdateIssuesStatus
passed affected release checks together with the PostgreSQL listener.
The approval-to-cancellation test uses a real blocked migration.
Run 49198793868 on aff1a51 is still in progress. Full regression on
this integration is pending. Next cover access and role grant completion
after a final approval, including partial failures and IAM contention.

### Grant completion on final approval

CI 49198793868 passed on aff1a51 in 66m46s. The next push includes
845bd1c, 32cf2bb and the CI split 970e13a. Its rollout group saw a
retry snapshot after DONE but before the Go status comment. Check both
writes before taking the snapshot. Grant completion passed local checks
for 16 affected suites. Full CI remains pending.

### Statement summaries for constant projections

Run 49206521146 on 970e13a passed build, identity, catalog and HA.
The rollout group failed on an intermediate activity snapshot. The
next push contains 6dfd052, c91eba3 and 2f19ddb. Run 49209859376 on
2f19ddb is pending. The local report worker passed affected checks.
Next connect synchronized targets to syntax-only review completion
and exercise the owner fence through a process restart.

### Synchronized syntax review through restart

Run 49209859376 on 2f19ddb passed build, rollout, catalog and HA.
Identity stopped at an actuator replica count of one versus two.
The differential bootstrap now drops exited bootstrap heartbeats before
cloning synthetic metadata. The live single-server check requires one
active replica. Run 49213845303 on e1c5ff1 is pending.

Local synchronized syntax reviews passed restart, rollback, retry and
the affected approval and rollout suites. Full regression on this batch
is pending. Next exercise standard review rules for constant projections
and PostgreSQL task dispatch from committed pending-run promotions.

### PostgreSQL dispatch and standard review policies

CI 49213845303 passed all four groups and the build on e1c5ff1.
It took 35m08s. The next batch includes synchronized review recovery
16ca79a, the CI probes job 2fea537, standard rule coverage for table-free
projections, PostgreSQL task wakeups and shared rollback predicates.
Twenty-five affected suites passed locally. Full CI for this batch is
pending. Next cover prior-backup preparation and driver failures.

### PostgreSQL prior backup and recovery

CI 49218340100 passed on 3c4d102 in 26m39s including the new probes job.
The next local integration covers backup setup errors, synchronized
INSERT-only sheets and one bounded UPDATE or DELETE. The crash verifier
checks for a single surviving archive and no replay after heartbeat
expiry. Publication and full CI evidence are separate. Multi-command
archives, asynchronous schema refresh and general backup parsing remain
open.

### PostgreSQL batch archives and cancellation

The local integration on d8294b9 covers multiple row copies, repeated
writes, rollback previews and cancellation while waiting for a table.
All 20 affected suites passed. The new revision still needs full CI.
Next implement PostgreSQL review findings, thread retention and recovery.

### PostgreSQL rule findings and recovery

CI 49222225078 passed on d8294b9 in 26m06s. The multi-table archive
revision d93d0e6 is in CI 49225522620. The local review integration
adds WH101 findings on a bounded PostgreSQL sheet and preserves the
thread lifecycle on a retry after a crash. Generated types now live in
a separate workspace crate. Full CI is pending for these changes.
Other rule types, multi-target evaluation and engine coverage remain open.

### SQL review across PostgreSQL and MySQL

CI 49225522620 passed on d93d0e6 in 30m30s. Review findings on 6e33be4
are in CI 49229644231. Local integration now covers bounded SQL-only
rules across homogeneous target sets and the two dialects. The 17
affected suites passed. Full CI for this revision is pending. The next
task execution dependency is first-time schema synchronization.

### First PostgreSQL schema history

CI 49229644231 passed on 6e33be4 in 28m08s. CI 49233546825 is running
on 87909ce. The local baseline integration passed all 21 affected suites.
It covers initial history, stale projection writes, failures between
commits and abandoned runs. Full CI for this revision is pending.
Next, use the same snapshot path after versioned release execution.

### Versioned PostgreSQL release execution

CI 49233546825 passed on 87909ce in 27m54s. Baseline bb87e1a is in CI
49237552893. Versioned execution passed 14 affected suites locally.
The fixture uses BatchRunTasks, GetTaskRunLog and BatchCancelTaskRuns
against both servers. Full CI for this revision is pending. The next
workflow covers schema changes and mixed DDL and DML transactions.

### PostgreSQL DDL and NOT NULL metadata

Local DDL integration on top of 291e315 passed 15 affected suites.
CI 49237552893 on bb87e1a then exposed omitted PostgreSQL 18 constraint
names. The corrected reader and expanded fixture passed the three affected
workflows on both 16.16 and 18.7. The next combined push needs full CI.
Explicit database synchronization and cache miss refresh are next.

### Explicit database synchronization

The local batch on fd14e04 covers PostgreSQL SyncDatabase, queued
BatchSyncDatabases and lazy cache misses for schema and metadata.
The worker reloads live target settings before contacting the database.
The restart probe interrupts a blocked projection, drains another
request after restart and verifies that resubmission is necessary.
A separate draft adds the Go replica guard, retries a failed migration
snapshot through this queue and connects instance discovery to it.
Keep the two revisions together for publication. Periodic scheduling,
broader catalog coverage and performance acceptance remain open.

Full CI 49244262426 passed for fd14e04. The initial local release
comparison stopped on the retired instance error. The correction is
batched with the new instance endpoints, HA guard, registration and
failed history recovery for a single integration run.

The combined debug comparison now covers startup replica grace, queue
suspension and resumption, discovery after registration and a second
schema projection after a failed history insert. Recheck shared replica
consumers including actuator, automatic rollout, review restart and
plan recovery in the integration matrix.

Local integration passed its gates and 26 affected verifier commands
with six existing auth-info differences. CI 49255380706 passed for a8bfe7b.
Periodic scheduling is being developed separately. The active PostgreSQL
catalog subset and loopback or verified TLS transport restrictions still
apply. Live reads on retired targets with usable credentials remain open.

### Periodic PostgreSQL discovery, archive projection and cancellation

A paired run used the production fifteen-minute timer on Go and Rust,
including the HA grace period, disabled schedules, an archived project,
the transaction lock and database pagination. The next debug builds
verified archive metadata after prior backup and plan check cancellation
while a sheet read was blocked. The local and replica cases retain the
waiter on an older input version and release it on a matching signal.

The integration freeze passed descriptor checks, formatting, clippy and
442 workspace tests with five ignored. General catalog introspection,
durable refresh queues and broader SQL review coverage remain open.

Local release verification passed 18 affected suites. The full matrix,
including the release timer comparison, awaits CI for this push.

### SQL Review V2 primary keys

Compared PostgreSQL and MySQL primary key findings on synchronized
targets. Cover replacement, reordered targets, empty catalogs, composite
keys and sheets containing both keyed and keyless tables. Continue to
defer mixed schema changes and arbitrary SQL.

Local integration passed with 11 affected release suites, including
review restart, thread updates and automatic rollout. The full CI
matrix for this revision is pending.

### Versioned release checks

Implemented project authorization, database groups, ordered sampling,
scoped sheet validation, revision comparison, bounded constant SELECT
checks and VCS admission. The debug ReleaseService comparison passed
87 cases and 32 Web calls. Analysis is limited to at most 16 files and
16 expanded targets. Declarative checks, custom rules, arbitrary SQL
and the full engine and advisor matrix remain open.

The release checks passed local gates and 10 affected suites with six
previously recorded auth-info differences. Full CI is pending for this
revision. The preceding periodic release comparison passed in run
49262877724 on d96242e.

### PostgreSQL composite keys and DROP COLUMN

Extended the migration executor and schema history projection together.
The paired DDL comparison includes transaction rollback, partial
autocommit, a process interruption and replica recovery. Both PostgreSQL
16 and 18 passed the debug comparison. General index definitions,
CASCADE and arbitrary DDL remain open.

Local integration passed 10 affected suites. Full CI is pending for
the composite key revision.

### PostgreSQL row selection, prior backup and restore

Extended UPDATE and DELETE through execution, grouped backup and
rollback preview. Added grouped AND/OR, BETWEEN, boolean tests,
IS DISTINCT FROM and simple arithmetic assignments. The paired
fixture covers multiline SQL, Unicode text, embedded semicolons,
quoted names and repeated writes to one relation. General expressions,
subqueries and arbitrary nested conditions remain open.

Full CI 49273009952 on 8f6cfd6 passed all seven jobs in 31m05s.
Composite key commit 3c86e56 was published after that run and has
its own check in 49278560473.

The local integration passed 112 paired cases. Full CI for this
revision remains pending.

### SQL Review V2 and rollout after corrected writes

PostgreSQL and MySQL explicit policies now cover simple filtered
writes alongside missing WHERE clauses and null comparisons. The
submitted issue comparison checks approval at both generations and
the task's corrected sheet hash after review completion. Compound
predicates, broad SQL parsing, default-policy DML and AI remain open.

The local integration passed 303 paired cases. Full CI for this
revision remains pending.

### PostgreSQL SQL Editor queries

The first Query slice handles constant SELECT statements and aliases
on a database with one admin source and no enforced query data policy.
It covers database and query permissions, scoped names, read-only
execution, typed results, full query history and audit row omission.
Table reads, masking, access grants, general routing, other engines,
EXPLAIN, AdminExecute and Export remain open.

CI [49278560473](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49278560473)
passed all seven jobs on 3c86e56 in 29m37s. The DML and SQL Editor
integration checks are tracked separately.

The SQL Editor release comparison passed 28 cases plus eight browser
calls and three Rust guards. The broader local batch retained six
known auth_info differences. Full regression on the new SHA is pending.

### PostgreSQL object definitions and SDL downloads

GetSchemaString and GetDatabaseSDLSchema now read a bounded subset of
stored PostgreSQL metadata. The debug comparison covers shared and
project names, IAM failures, missing objects, default and explicit file
formats, SQL content, ZIP entries, REST and browser clients. Client
metadata overrides, dependency graphs, advanced constraints, other
object types and other engines remain open.

CI [49283807117](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49283807117)
passed all seven jobs on a60d3d4 in 27m56s, covering both PostgreSQL
task predicates and DML review. The query revision 5a4a8f5 has a
separate run in 49288971142.

The local release comparison passed all 30 schema export cases and
eight browser calls. Eleven affected suites completed with the six
known auth_info differences. Full CI for schema export is pending.

### PostgreSQL table lifecycle in Task Executor

Extended scoped public-table DDL to rename tables and constraints
and drop a single table with optional IF EXISTS. The workflow checks
rollback, blocked drops, post-commit catalog history, audit records
and replica abandonment after an interruption. Multi-table drops,
CASCADE and general DDL remain open.

CI [49288971142](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49288971142)
passed all seven jobs on SQL Editor revision 5a4a8f5 in 27m28s.
The schema export commit 9e5f0ae was published after that run.

Local gates and 13 affected suites passed. The full matrix for this
change is pending. The preceding schema export build is being checked
in run 49294256035.

### ReviewRun for primary keys added later in the sheet

For PostgreSQL and MySQL policies, follow ADD PRIMARY KEY on an
earlier CREATE TABLE. The paired fixture adds one composite key
and leaves the other table unkeyed, reverses the targets, then
adds the remaining key. Only the outstanding thread stays open.
Existing tables, named constraints and arbitrary ALTER statements
still require broader analysis.

The schema export run [49294256035](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49294256035)
passed all seven jobs on 9e5f0ae in 27m21s. Table lifecycle revision
82644a9 was published afterward and has separate checks.

Eleven affected suites passed locally. Full CI for ReviewRun remains
pending. Table lifecycle checks run separately in 49299533672.

### Add primary keys from review through PostgreSQL execution

Review accepts an explicit PostgreSQL constraint name when the sheet
creates a table before adding its key. The executor validates column
types before claiming and projects committed keys in catalog order.
The paired workflow covers duplicate data, a successful composite
key, interrupted metadata finalization and thread retirement.
Existing tables, autocommit key attachment, arbitrary column types
and general SQL parsing remain open.

Table lifecycle [CI 49299533672](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49299533672)
passed all seven jobs in 24m43s on 82644a9. ReviewRun ac16440 was
published afterward.

Local integration passed 17 suites covering review, execution, schema
sync and recovery. Full CI for this revision remains pending. ReviewRun
ac16440 has its own run in 49304589022.

### PostgreSQL SQL Editor data source routing

Query resolves an explicit admin or reader ID and otherwise prefers
one reader. Apply the reader feature and instance activation checks
and the default admin restriction for licensed query policies. With
column masking enabled, constant projections include one empty reason
per output column. Enforced QUERY_DATA policy limits, table access,
masking actual table data, grants and other engines remain open.

ReviewRun [CI 49304589022](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49304589022)
passed all seven jobs in 26m19s on ac16440. PostgreSQL key attachment
commit 4454a55 followed that run.

Nine affected suites completed locally with the six known auth_info
differences. Full CI remains pending. The preceding change 4454a55
has separate checks in 49310128101.

### SQL Editor query plans

Implemented the Query explain option for bounded PostgreSQL literal
projections. Compare default and explicit formats, batches, ignored
row limits, reader routing, project-scoped REST and binary and JSON
Connect-Web calls. General plans over tables remain open.

The key attachment [CI run 49310128101](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49310128101)
passed on 4454a55 in 28m35s. Reader routing commit 9773093 followed
and has its own run in 49316371806.

Local release checks passed with 451 Rust tests and five ignored.
Nine affected suites covered 395 cases and 100 browser calls, including
the six reviewed auth_info differences. Full CI for EXPLAIN is pending.

### SQL Editor query policy and multi-row limits

Implemented request and licensed policy limits for bounded PostgreSQL
constant reads and workspace control over explicit admin selection.
The verifier uses Free, Team and Enterprise fixtures. Reopen both
servers on the same metadata after installing policies, then issue
two simultaneous requests with different limits and check their
individual results, history and audit records. The full workflow for
queries involving tables, grants and masking remains open.

Reader routing commit 9773093 passed all seven jobs in
[CI 49316371806](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49316371806)
in 27m43s. EXPLAIN commit 67002e7 was published after that run.

Query policy passed local release gates with 453 tests and five
ignored. Eight affected suites covered 437 cases and 96 Connect-Web
calls with six known auth_info differences. Full CI is pending.

### SQL Editor downloads

Implemented SQLService.Export for bounded PostgreSQL constants and
integer UNION ALL chains in CSV and JSON download mode. The existing
SQL verifier now exercises both methods in CI. General queries, SQL
and XLSX formatting, encrypted ZIPs, grants and remote delivery remain
open. Full CI for this revision is pending.

EXPLAIN commit 67002e7 passed all seven jobs in
[CI 49322556449](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49322556449)
in 26m34s. Query policy commit 724560f followed.

Local download checks passed with 454 tests and five ignored. Eleven
affected suites covered 624 cases and 148 browser calls, including
six reviewed auth_info differences. Await full CI after publication.

### Text changes with PostgreSQL prior backup

Extended ReviewRun and the PostgreSQL migration worker for text
patterns and literal appends. The fixture now exercises the complete
review thread history across pages. Compare archive selection and
generated rollback by executing the restore against separate managed
databases. Check a transaction failure, a committed append followed by
process loss and two blocked writers on restart. Full CI remains pending.

Local integration passed with 456 tests and 15 affected release suites.
The full matrix is pending for this change. Query policy at `724560f`
passed all seven CI jobs in run 49328493494.

### JIT requests through approval

Added CreateAccessGrant to the generated transport and REST gateway.
The differential follows a request through self-approval denial and a
separate administrator vote, compares the immediate path and inspects
both failed and contended project issue allocation. Work on more general
query and approval expressions remains open. CI is pending.

### Compare stored and proposed PostgreSQL schemas

Added DiffMetadata and DiffSchema for a bounded public schema. The
fixture compares raw DDL, stored metadata and changelog history through
Connect and REST. It applies twelve matched previews in isolated
transactions to check PostgreSQL column types, order and nullability.
Full CI is pending.

### SQL Editor download formats

Extended the existing constant projection export to SQL and XLSX for
single statements and batches. Compare permissions, reader limits,
history, audits, REST and binary and JSON Connect-Web. Table queries,
encrypted archives and remote delivery remain open. CI is pending.

### PostgreSQL integer column migrations

Extended Task Executor to apply integer type changes. The fixture follows
an integer-to-bigint preview into a scheduled task and checks a value
above the original integer range. Other scenarios combine type changes
with a later failing statement, lock contention and process interruption
after commit. Full CI is pending.

### PostgreSQL creation worker

Connected CreateRollout and BatchRunTasks to managed database creation,
including project-scoped targets and an environment override. This slice
accepts generated UTF8 sheets without explicit collation. Additional
encodings, collations, tenant mode and other engines remain open.
Full CI for this revision is pending.

### PostgreSQL default values

Extended the managed DDL worker and schema capture for nonnegative
integer, boolean and bounded printable ASCII text defaults. Tested
omitted fields on insert, values on existing rows, changes and removal,
rollback, contention and an interrupted run after commit. Broader
expressions, generated columns and identity columns remain open.
Full CI for this revision is pending.

### Rust metadata startup

Added empty PostgreSQL initialization, concurrent startup coordination
with Go, and the migration chain from 3.24.2 through 3.25.3. The test
reconstructs the affected prior table shapes from pinned SQL. A full
historical installation, earlier version chains and data migrations
implemented in Go still need separate verification. Full CI is pending.

### Historical metadata and draft issues

The 3.21.0 fixture comes from the LATEST.sql of source ancestor
`bb44f0d98496c3b8f9692e98af23df8b3a30ef3b`. Both current servers
upgrade independent copies. The workflow covers 103 projects, changed
eligibility during a plan lock, a rejected second batch and recovery,
colliding plan IDs, saved queries and stars, token hashing, instance
sync settings and existing project approval defaults. Older schema
versions and full text search segmentation remain open. CI is pending.

### Audit history upgrades

Extended startup to 3.13.20. Added a historical schema fixture from
source ancestor `6f7c2c65fed465c59ee85668868f13c3b644c432`, 91 more
pinned SQL files and a Rust port of the audit reference backfill.
Earlier schemas remain open. CI for the combined upgrade path is pending.

### Metadata upgrades from 3.5.14

Tested the historical two-column version history from source ancestor
`699c507f1ddf527f3457a2c26c63635884bdf86a`. Coverage now includes
four starting schemas, fresh startup and a mixed replica race. The
3.24.2 fixture reconstructs affected shapes. The other three start
from historical LATEST.sql. Earlier formats and complete historical
data coverage remain open. Full CI is pending for this group.

### 2026-12-15 Authentication discovery diagnostics

The malformed JSON and protobuf cases for GetAuthenticationInfo now compare
the full error response with Go, including gzip and token positions.
Eight affected release suites ran against disposable metadata databases.
Discovery matched 65 of 66 cases. The abruptly closed OIDC response remains
different, and the existing login REST audit user-agent distinction remains.
The shared release build took 664 seconds wall time and affected checks took
109 seconds. Full CI is pending. Continue with SQL Review V2 constraint
drops, finding lifecycle and recovery during completion.

### 2026-12-15 ReviewRun constraint drops

Implemented bounded MySQL and PostgreSQL DC101 detection, target filtering
and thread reconciliation. Tested reordered and corrected sheets, audit,
approval gates and replica loss during completion on isolated PostgreSQL.
Local release and affected comparisons passed. Full CI pending. Continue
with PostgreSQL Task Executor constraint changes and crash recovery.

### 2026-12-15 Named keys and restricted PostgreSQL drops

Task Executor now supports explicit primary key names during creation and
single-action DROP CONSTRAINT with optional IF EXISTS and RESTRICT in public.
Fifteen affected suites passed locally, including replica recovery and schema
history. Full CI pending. Continue with ReviewRun reconciliation of DC101
and PK102 under overlapping policies and replacement primary keys.

### 2026-12-15 SQL Review V2 primary key loss

PK102 and DC101 now reconcile independently for bounded MySQL and PostgreSQL
drops. The 8 affected release suites passed locally. Full CI is pending.
Next, exercise PostgreSQL editor results and exports with multi-column sets.

### 2026-12-15 SQL editor unions and exports

Multi-column PostgreSQL literal sets work across Query and Export with
the existing access checks. Local release and affected suites completed.
Full CI pending. Next, stop background scheduling before releasing the
replica heartbeat and verify interrupted review recovery on shutdown.

### 2026-12-15 Runner shutdown and interrupted reviews

Schedulers and queue consumers now stop before heartbeat deletion.
Local release and 11 affected suites passed. Full CI pending.
Next, cancel blocked PostgreSQL target statements and compare uncommitted
writes and abandoned runs across graceful restart.

### 2026-12-15 PostgreSQL task cancellation at shutdown

Managed PostgreSQL task sessions now receive cancellation on shutdown.
Local release and affected checks passed. Full CI pending. Next, compare
named primary key replacements through review, execution and restart.

### 2026-12-15 PostgreSQL named primary key replacements

Named key replacements on fresh PostgreSQL tables passed local review,
execution, rollback and restart checks. Full CI pending. Next, verify
encrypted SQL Editor downloads and audit redaction on the same client paths.

### 2026-12-15 Encrypted SQL Editor downloads

The SQL Editor supports password-protected downloads for bounded
PostgreSQL projections. Local release and affected suites completed with
the existing authentication discovery exception. Full CI pending. Next,
match active JIT grants and verify revocation across query and export.

### 2026-12-15 SQL Editor JIT permissions

Bounded PostgreSQL Query and Export now consume matching JIT grants.
General table reads and column masking remain open. Local release checks
completed with the existing authentication discovery exception. Full CI
pending. Next, reconcile SQL Review V2 findings for compound predicates.

### 2026-12-15 PostgreSQL compound review conditions

SQL Review V2 handles bounded compound PostgreSQL filters. Fingerprints
retain byte offsets and the UI receives character positions. Debug and
release checks passed locally. Full CI pending. Next, extend PostgreSQL
catalog synchronization and transactional DDL to standalone indexes.

### 2026-12-15 PostgreSQL standalone indexes

SyncDatabase and the task executor handle standalone PostgreSQL B-tree
indexes with direct column keys. Local release comparisons passed. Full
CI pending. Partial indexes, expression keys and concurrent builds remain open.

### 2026-12-15 Deferred PostgreSQL constraints

The PostgreSQL catalog and task runner preserve named unique keys and
deferral timing. The focused development mode leaves the full release
and CI checks unchanged. Full CI pending. Next, export these synchronized
keys through GetSchemaString and GetDatabaseSDLSchema.

### 2026-12-15 Schema exports with PostgreSQL indexes

PostgreSQL exports now render simple literal defaults and direct keys,
including named unique constraints, deferral timing and explicit NULL
placement. Full CI pending. Next, render the schema editor's draft metadata.

### 2026-12-15 PostgreSQL schema editor drafts and column defaults

GetSchemaString renders supported draft schemas. DiffMetadata can create,
change and drop literal defaults on a simple public table. The PostgreSQL
executor accepts required columns with defaults and quoted text casts.
General expressions, multi-table planning and combined same-column
conversions remain open. Affected release checks passed. Full CI pending.

### 2026-12-15 Review synchronized primary key replacements

ReviewRun recognizes an adjacent PostgreSQL DROP CONSTRAINT and ADD
PRIMARY KEY on a synchronized table with direct integer or UUID columns.
Require proof on every target. More complex key changes remain open.
Affected release checks passed. Full CI pending.

### 2026-12-15 PostgreSQL column catalog batching

PostgreSQL catalog sync and migration snapshots read columns for eight
tables per batch. Local release comparisons passed, including stale writes,
restart and task execution. Full CI pending. Broader engine coverage,
runtime benchmarks and comprehensive schema support remain open.

### 2026-12-15 PostgreSQL table and column comments

PostgreSQL sync, schema exports and transactional migration tasks
handle simple table and column comments. General COMMENT statements
and index comments remain open. Affected checks passed. Full CI pending.

### 2026-12-15 PostgreSQL editor ordering and pagination

PostgreSQL literal SELECT batches support ordinal ordering and offsets.
The query policy still caps each result and a grant still matches only
the original statement. General table reads and column masking remain
open. Affected release checks passed with the known authentication
discovery exception. Full CI pending.

### 2026-12-15 Issuer discovery field order and TLS framing

GetAuthenticationInfo parses the public issuer endpoint in wire order.
Keep strict TLS framing. The unframed abrupt close, four refresh parser
diagnostics and the REST login audit agent remain known differences.
Local affected checks completed. Full CI pending.

### 2026-12-15 Refresh failures after session consumption

Refresh compares profile and membership diagnostics without the previous
allowlist. Token replay, contention, blocked request cancellation and the
Connect-Web fixture remain covered. Other malformed protobuf JSON values
and general decoder parity remain open. Local affected checks passed.
Full CI pending.

### 2026-12-15 PostgreSQL review and execution of mixed tables

Review and migration execution now accept plain text, boolean and date
columns beside integer or UUID primary key members. Type coverage for keys
and general SQL syntax remains limited. Local affected checks passed.
Full CI pending.

### 2026-12-15 Retention and stale-run recovery under contention

The cleaner follows the lifetime of the worker while waiting for metadata
locks. Checked cancellation during shutdown, restart under contention and
recovery after release. Long waits can delay that replica's maintenance.
Local affected checks passed. Full CI pending.

### 2026-12-15 Direct database change issue creation

Direct database change issues use the plan lock and start review before
approval. Checked creation through Connect-Web, REST and allowMissing,
plus release of a held rollout. Project webhooks, grant issues and complete
tokenization parity remain open. Local affected checks passed. Full CI pending.

### 2026-12-15 Issue submission notifications and grant retries

Submitted database changes now notify matching project webhooks after
activity recording. Local release comparisons and separate loopback checks
passed. CI pending. Grant retries cover access and project roles.
General grant CEL, direct messaging and other event types remain incomplete.

### 2026-12-15 PostgreSQL negation and prior backup

PostgreSQL review and execution now handle negation on bounded predicates
and single-level groups. Checked managed rows, rollback, archive metadata,
review findings and recovery. Full CI pending.

### 2026-12-15 Rollout webhook dispatch

Completion and failure ledger winners dispatch rollout notifications.
Compared task skip and executor failures on loopback, including environment
selection, reset and duplicate suppression. Local affected gates passed.
Full CI, including the real HA grace period, pending.

### 2026-12-15 PostgreSQL type modifiers across review, execution and export

Review and execution accept composite keys on tables containing sized
numeric, timestamp and character columns. PostgreSQL casts now cover bounded integers, numeric scale,
finite floats, Booleans, character strings, dates, local times, timestamps and UUIDs through query
and download. General relation queries and column masking remain open.
Affected release checks passed.
Full CI pending.

### 2026-12-15 Grant approval conditions

Access requests and grant retries can select approval templates by target,
role, requested lifetime and project. Unknown CEL inputs still fail closed.
General role binding expressions and query resource extraction remain open.
Affected release checks passed. Full CI pending.

### 2026-12-15 PostgreSQL scalar primary keys

PostgreSQL primary keys can reference supported scalar columns in review,
execution and synchronization. Nondefault collations, expression indexes
and general schema changes remain open. Affected release gates passed.
Full CI pending.

### 2026-12-15 PostgreSQL typed schema previews

PostgreSQL typed column previews now cover metadata, raw SDL and changelog
targets. Compared table creation and a second migration from synchronized
metadata. Quoted defaults in CREATE, unrelated edits to database context,
arbitrary type changes and multiple tables remain open. Affected checks
passed. Full CI pending.

### 2026-12-15 MySQL prior backup previews

The rollback preview supports bounded MySQL deletes and literal updates.
Compared generated SQL against Go and applied four previews on MySQL.
Backend execution through a MySQL driver remains open.
Affected release checks passed. Full CI pending.

### 2026-12-15 MySQL instance preview and validation

MySQL instance previews and validation now support password authentication
over loopback. Remote TLS connections and general MySQL execution remain open.
Affected release checks passed. Full CI pending.

### 2026-12-15 MySQL catalog synchronization

Explicit MySQL instance synchronization can discover databases and refresh
empty schemas. Scheduled MySQL scans, nonempty projections and target
execution remain open. Affected release checks passed. Full CI pending.

### 2026-12-15 MySQL InnoDB schema projections

MySQL database sync supports a subset of InnoDB tables with primary keys.
Foreign keys, checks, programmable objects and execution
remain open. Affected release checks passed. The shared 15-minute MySQL
schedule and full regression matrix are pending exact-revision CI.

### 2026-12-15 MySQL editor and downloads

MySQL supports SQL editor projections of constants and four download formats
on loopback. Table reads, general expressions and explain plans remain open.
Affected release checks passed. Full CI pending.

### 2026-12-15 PostgreSQL 18 editor constraints

Fixed the synchronized NOT NULL preview failure observed on the PostgreSQL
18 path. Affected local checks passed. The combined revision including
the intervening MySQL commits still requires exact-SHA CI.

### 2026-12-15 MySQL review and migration prerequisites

ReviewRun handles additional MySQL scalar declarations. The migration
executor resolves known prerequisite failures. Managed MySQL migration
execution and crash recovery remain open. Affected release checks passed.
Full CI pending.

### 2026-12-15 MySQL database creation

MySQL creation tasks accept checked utf8mb4 sheets on loopback.
General migration execution, broader transports and collation support
remain open. Affected release checks passed. Full CI pending.

### 2026-12-15 MySQL transactional migrations

MySQL migration tasks handle a subset of integer DML on InnoDB.
General SQL, DDL, backup execution and retry policies remain open.
Affected release checks passed. Full CI pending.

### 2026-12-15 MySQL transfer recovery

MySQL integer transfers and stale worker cleanup passed affected tests
before and after managed commit. Autocommit, arbitrary expressions and
automated history reconciliation remain open. Full CI pending.

### 2026-12-15 MySQL independent statement commits

MySQL txn-mode=off supports the existing bounded integer DML grammar.
DDL, release sheets and backup execution remain open. Affected checks
passed. Full CI pending.

### 2026-12-15 MySQL additive schema migrations

MySQL migration tasks accept a single additive DDL statement within
the integer InnoDB subset. Mixed DDL and DML, arbitrary schemas, release
sheets and backup execution remain open. Full CI pending.

### 2026-12-15 MySQL versioned releases

MySQL versioned releases support bounded files on an existing schema.
Declarative releases, arbitrary SQL and backup execution remain open.
Affected checks passed. Full CI pending.

### 2026-12-15 MySQL prior backup execution

MySQL prior backup covers a single keyed integer statement. Multi-table
and multi-statement archives, complex predicates and full backup recovery
remain open. Full CI pending.

### 2026-12-15 MySQL multi-statement backup

Prior backup now accepts several bounded same-operation statements
against one InnoDB table. Multi-table backups and complex predicates
remain open. Full CI pending.

### 2026-12-15 MySQL review of migration sheets

ReviewRun accepts explicit InnoDB tables with bounded integer defaults
and compact compound filters. General MySQL parsing and nested MySQL
predicates remain open. Full CI pending.

### 2026-12-15 Nested review conditions and automatic rollout

ReviewRun handles bounded nested MySQL and PostgreSQL filters.
Verified MySQL correction through automatic rollout creation with
manual task execution. General expressions and subqueries remain open.
Full CI pending.

### 2026-12-15 MySQL prior backup cancellation

Task cancellation now interrupts MySQL backup queries that wait on
a source row. Multi-table backup and general expressions remain open.
Full CI pending.

### 2026-12-15 MySQL generated columns in prior backups

MySQL integer DML supports generated columns outside the write set.
General SQL and multi-table changes remain open. Full CI pending.

### 2026-12-15 MySQL key lists and rollback

Keyed MySQL mutations support bounded integer IN lists. Subqueries
and arbitrary expressions remain open. Full CI pending.

### 2026-12-15 MySQL bulk inserts

The MySQL review and execution paths accept bounded integer row lists.
General insert expressions and multi-table work remain open. Full CI pending.

### 2026-12-16 MySQL transactions across tables

Bounded MySQL integer mutations can span InnoDB tables in a single
transaction. Multi-table backup and independent commits across tables
remain open. Full CI pending.

### 2026-12-16 MySQL archive groups

MySQL keyed updates and deletes can back up several tables in a sheet.
Mixed insert and update sheets and arbitrary joins remain open.
Full CI pending.

### 2026-12-16 MySQL mixed writes and durable prefixes

Multi-table independent commits and mixed integer inserts with keyed
backup now have Go/Rust fixtures. Backup with transaction directives,
arbitrary joins and production MySQL workloads remain open.
Full CI pending.

### 2026-12-16 MySQL release schema dependencies

Versioned MySQL releases can use integer columns introduced earlier
in the same release. Tested standard DDL and versioned tasks with prior
backup enabled. Declarative releases and arbitrary DDL remain open.
Full CI pending.

### 2026-12-16 Versioned retries after sheet retirement

Versioned retries use applied revisions before fetching pending sheets
in PostgreSQL and MySQL. Concurrent revision removal after claim and
declarative release support still need separate verification.
Full CI pending.

### 2026-12-16 MySQL review of additive DDL

ReviewRun handles a bounded sequence of MySQL table creation, additive
DDL and integer inserts. Arbitrary mixed DDL, joins and more complex
constraints remain open. Full CI pending.

### 2026-12-16 Release revision changes during claim

The worker reconciles both new and retired revisions during claim.
Concurrent changes after the execution snapshot and declarative
releases remain open. Full CI pending.

### 2026-12-16 MySQL query and export pages

The MySQL SQL editor supports bounded multirow literal projections.
Table reads, joins and arbitrary expressions remain open. Full CI pending.

### 2026-12-16 MySQL literal query plans

MySQL query plans support bounded literal projections. General table
plans and arbitrary SQL remain open. Full CI pending.

### 2026-12-16 Typed MySQL editor results

MySQL editor accepts bounded casts, backtick aliases and comma limits.
Arbitrary expressions, table reads and general masking remain open.
Full CI pending.

### 2026-12-16 MySQL backup with transaction directives

MySQL prior backup understands leading transaction directives for
bounded keyed writes. BOM-prefixed row backups and general joins remain
open. Full CI pending.

### 2026-12-16 MySQL bulk insert columns

MySQL bulk inserts accept ordered integer column lists across review
and release execution. General expressions, omitted keys and upserts
remain open. Full CI pending.

### 2026-12-16 MySQL multi-column updates

MySQL tasks can update multiple independent integer columns by key.
Arbitrary expressions, joins and changes to keys remain open.
Full CI pending.

### 2026-12-16 MySQL schema export

GetSchemaString and GetDatabaseSDLSchema handle bounded MySQL tables.
Views, routines, partitions and foreign keys remain open. Full CI pending.

### 2026-12-16 MySQL schema synchronization and DDL

MySQL sync supports unkeyed InnoDB tables and invisible or commented
secondary indexes. Functional indexes, foreign keys and views remain open.
Full CI pending.

### 2026-12-16 MySQL synchronized constraints

MySQL sync covers same-database foreign keys and CHECK clauses. Task
execution across cascading relationships, external references, views
and functional indexes remain open. Full CI pending.

### 2026-12-16 MariaDB preview and catalog sync

MariaDB supports loopback password previews, validation and explicit
catalog sync with empty databases. Nonempty schemas, other transports,
persistent connection changes and execution remain open. Full CI pending.

### 2026-12-16 MariaDB SQL editor

MariaDB supports persistent connection edits and bounded literal queries and exports.
Reads from tables, writes and general SQL remain open. Full CI pending.

### 2026-12-16 MariaDB table snapshots

MariaDB sync covers ordinary InnoDB tables with supported defaults.
Foreign keys, checks, views and general SQL remain open. Full CI pending.

### 2026-12-16 MariaDB constraints and DDL

MariaDB supports same-database composite references, checks and
bounded DDL reads. Cross-database keys, views, routines and general SQL
remain open. Full CI pending.

### 2026-12-16 MariaDB creation worker

The task executor supports bounded MariaDB creation. General DDL,
DML and versioned releases on MariaDB remain open. Full CI pending.

### 2026-12-16 MariaDB rule review

ReviewRun handles bounded MariaDB create and additive changes and
DML predicates. Full dialect coverage remains open. Full CI pending.

### 2026-12-16 MariaDB data migrations

The MariaDB worker handles bounded integer DML with transaction
directives, additive DDL and versioned files. Row archives remain open. Full CI pending.

### 2026-12-16 MariaDB discovery and missing metadata

MariaDB now participates in periodic discovery. Unsynced reviews
report missing metadata. Full CI including the real tick remains pending.

### 2026-12-16 MariaDB row archives

The MariaDB worker can archive ordinary integer rows and preview
restores. Generated columns and wider SQL remain open. Full CI pending.

### 2026-12-16 MariaDB generated columns

MariaDB sync and integer row recovery cover generated columns.
Unsupported expression forms remain deferred. Full CI pending.

### 2026-12-16 MariaDB timestamp defaults and invisible columns

MariaDB schema reads cover bounded timestamp defaults and invisible
columns. Full CI pending.

### 2026-12-16 Redis database discovery

Standalone Redis discovery covers loopback password connections.
TLS, Sentinel, cluster, query and mutation paths remain open. Full CI pending.

### 2026-12-16 Redis connection lifecycle

Standalone Redis instance changes now use the existing metadata and audit
paths, including verified mutual TLS. Sentinel, cluster and query execution remain open. Full CI pending.

### 2026-12-16 Redis editor reads

The SQL editor supports bounded standalone Redis reads on loopback.
Cluster, Sentinel, general command parsing and masked reads remain open. Full CI pending.

### 2026-12-16 Migration task prerequisites

The task worker now handles missing Redis migration inputs. Live Redis
sheet execution and recovery of its side effects remain open. Full CI pending.

### 2026-12-16 Review metadata failures

Review workers resolve additional metadata errors before SQL analysis.
The checks do not establish live driver or SQL dialect parity. Full CI pending.

### 2026-12-16 Descriptor generator cache reuse

Descriptor generation now reuses executable cache entries across temporary directories. Logout matched in all 42 cases. AuthInfo retained one documented TLS difference out of 80 cases. Full CI pending.

### 2026-12-16 Rollout capability errors

Rollout reads now distinguish missing engine capabilities from malformed
backup inputs. Full CI pending.

### 2026-12-16 Submitted plan edits

Plan spec updates now reset approval on submitted grant issue links.
A concurrent rollout prevents the edit and keeps approval intact.
Role requests now reuse approval routing and IAM completion. Full CI pending.

### 2026-12-16 MySQL and MariaDB TLS

MySQL and MariaDB support verified TLS and optional client certificates
on loopback using a supplied CA. External hosts, system trust and complete
worker coverage remain open. Full CI pending.

### 2026-12-16 Worker recovery with mutual TLS

MySQL and MariaDB worker recovery now covers a switch to mutual TLS before the last two crash scenarios. Grouped CI pending.

### 2026-12-16 InnoDB release columns

Versioned releases can now use multiple integer columns from an earlier
InnoDB CREATE statement. MySQL reports PROCESS denial during baseline and final sync. Full CI pending.

### 2026-12-16 Column removal and primary keys

The rule worker distinguishes PostgreSQL and MySQL column drops when
a policy requires a primary key. [CI on 07f2e71](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49749563999) passed all seven jobs in 0:31:06.

### 2026-12-16 Rollout holds and writer contention

An open thread blocks automatic rollout before the writer lock. Review
restart and the transaction guard remain active. [CI on 4cead65](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49754945905) passed all seven jobs in 0:31:50.

### 2026-12-16 Redis collections

Redis editor reads include bounded collection lookups and partial batch
results on wrong types. [CI on 6fb3751](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49760646795) passed all seven jobs in 0:34:14.

### 2026-12-16 Redis SQL Editor downloads

Standalone Redis reads support CSV, JSON and XLSX downloads with
statement-scoped export checks. [CI on 6fb3751](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49760646795) passed all seven jobs in 0:34:14.

### 2026-12-16 MariaDB DDL review

MariaDB review distinguishes dropping a column from dropping a primary
key and tracks a later replacement. [CI on d5a0fae](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49767269257) passed all seven jobs in 0:33:11.

### 2026-12-16 Missing admin connections in task runs

Migration tasks now report missing admin connections with only read
replicas configured. Redis failures preserve backup log ordering.
[CI on bb70b9d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49774576953) passed all seven jobs in 0:31:15.

### 2026-12-16 Task release input validation

Task runs validate bounded release references and declarative file
inputs before the driver lookup. [CI on bb70b9d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49774576953) passed all seven jobs in 0:31:15.

### 2026-12-16 Additive declarative PostgreSQL releases

PostgreSQL supports one-table additive declarative releases under
a bounded schema check. [CI on 759439b](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49780501177) passed all seven jobs in 0:32:07.

### 2026-12-16 PostgreSQL declarative baseline and transaction boundaries

First-run baseline, multiple additive columns and blocked PostgreSQL
declarative cancellation have affected coverage. [CI on 83dc4ec](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49787643341) passed all seven jobs in 0:27:36.

### 2026-12-16 Shared PostgreSQL SDL previews and execution

PostgreSQL additive release execution shares the typed preview parser
and SQL renderer with DiffSchema. [CI on 83dc4ec](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49787643341) passed all seven jobs in 0:27:36.

### 2026-12-16 ReviewRun and task handling for PostgreSQL schema comment previews

ReviewRun and direct sheet tasks now accept the bounded public
schema comment preview. [CI on 93faa5c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49794858359) passed all seven jobs in 0:30:59.

### 2026-12-16 ReviewRun grouping by database engine

ReviewRun handles bounded mixed-engine target groups within a single
specification. [CI on 93faa5c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49794858359) passed all seven jobs in 0:30:59.

### 2026-12-16 Independent multi-spec ReviewRun claims

ReviewRun accepts independent direct change specifications with
bounded per-plan and sampled target counts. [CI on 455cac1](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49802263751) passed all seven jobs in 0:34:18.

### 2026-12-16 ReviewRun eligibility and shared DML targets

ReviewRun distinguishes SQL changes from release and creation specs.
Overlapping DML and mixed reviewer availability have affected coverage.
[CI on 455cac1](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49802263751) passed all seven jobs in 0:34:18.

### 2026-12-16 PostgreSQL default review policy resolution

Fresh PostgreSQL table previews have affected coverage for default
and inherited review rules. [CI on e5a7c0f](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49809970843) passed all seven jobs in 0:30:48.

### 2026-12-16 PostgreSQL writes under default review rules

Default PostgreSQL policies cover bounded integer writes on known
synchronized targets. [CI on e5a7c0f](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49809970843) passed all seven jobs in 0:30:48.

### 2026-12-16 PostgreSQL metadata TLS and mutual TLS

The metadata pool and dedicated worker connections support verified TLS
and optional client credentials. Absolute URL files can rotate credentials for
the same target. Changing only the contents of referenced PEM files needs restart.
[CI on 0690989](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49817035039) passed all seven jobs in 0:30:13.

### 2026-12-16 Typed PostgreSQL write reviews

Default PostgreSQL review accepts typed writes across bounded public relations.
[CI on 86a63bb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49823782041) passed all seven jobs in 0:28:25.

### 2026-12-16 PostgreSQL defaults and unique conflicts

PostgreSQL Task Executor handles bounded inserts using DEFAULT and ON CONFLICT
DO NOTHING. Conflict updates and query sources remain deferred. [CI on 2256bd9](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49830982530) passed all seven jobs in 0:31:38.

### 2026-12-16 Full policy MySQL and MariaDB writes

MySQL and MariaDB reviews resolve bounded writes on synchronized InnoDB tables.
[CI on 2256bd9](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49830982530) passed all seven jobs in 0:31:38.

### 2026-12-16 Structured PostgreSQL editor values

Query and Export accept bounded PostgreSQL JSON and network literals.
[CI on cc44584](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49838938474) passed all seven jobs in 0:29:46.

### 2026-12-16 Binary data and zoned timestamps in the PostgreSQL editor

Query and Export accept bounded PostgreSQL binary and zoned timestamp literals.
[CI on 76fa502](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49846325104) passed all seven jobs in 0:35:25.

### 2026-12-16 MySQL and MariaDB column defaults in migration sheets

Shared MySQL and MariaDB integer writes accept explicit DEFAULT for
non-key columns through review, execution and rollback preview. [CI on b21e231](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49854355036) passed all seven jobs in 0:33:26.

### 2026-12-17 MySQL and MariaDB primary key ranges

Bounded primary key ranges now flow through MySQL and MariaDB migration
tasks, archive and rollback preview. [CI on 4e0ded4](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49863886777) passed all seven jobs in 0:31:32.

### 2026-12-17 Compound filters under full review policies

ReviewRun validates bounded compound write filters against every synchronized
target before claiming a full-policy run. [CI on 4e0ded4](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49863886777) passed all seven jobs in 0:31:32.

### 2026-12-17 MySQL and MariaDB binary projections

MySQL and MariaDB editor projections preserve binary values through
query and export. [CI on 7cae9bb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49872205904) passed all seven jobs in 0:32:33.

### 2026-12-17 SQL editor timestamp precision

PostgreSQL, MySQL and MariaDB support bounded temporal precision in editor
queries and exports. [CI on 7cae9bb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49872205904) passed all seven jobs in 0:32:33.

### 2026-12-17 PostgreSQL task conflict updates

Task sheets and versioned files support PostgreSQL ON CONFLICT DO UPDATE
for literal, DEFAULT and EXCLUDED assignments. Prior backup for those
updates remains open. [CI on 5ab657d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49879132780) passed all seven jobs in 0:31:44.

### 2026-12-17 PostgreSQL SQL editor pilot

Measured the authenticated SQL editor on PostgreSQL with matched rows,
history and audit. Broader workloads and production concurrency remain open.
[CI on 5ab657d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49879132780) passed all seven jobs in 0:31:44.

### 2026-12-17 SQL editor request overhead

PostgreSQL editor statements pipeline description and execution. The
audit serializer omits rows before JSON conversion. [CI on 22a18fb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49886065850) passed all seven jobs in 0:29:56.

### 2026-12-17 SQL editor pilot after request changes

Repeated the one-client PostgreSQL pilot and preserved both raw datasets. [CI on 22a18fb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49886065850) passed all seven jobs in 0:29:56.

### 2026-12-17 Redis editor collection windows

Standalone Redis editor reads include bounded LRANGE, ZRANGE, ZREVRANGE,
ZRANK, ZREVRANK, TYPE, TTL and PTTL. [CI on 592d96b](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49894865486) passed all seven jobs in 0:33:40.

### 2026-12-17 MySQL and MariaDB duplicate key updates

Task sheets, versioned files and ReviewRun support bounded ON DUPLICATE
KEY UPDATE with same-column VALUES assignments. Prior backup and rollback
preview for these statements remain open. [CI on 592d96b](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49894865486) passed all seven jobs in 0:33:40.

### 2026-12-17 MySQL and MariaDB prior backup errors

Duplicate key updates with prior backup now terminate with the reference
error before mutation. Skipped backups still run the original sheet.
[CI on 53b3b0c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49906232625) passed all seven jobs in 0:28:57.

### 2026-12-17 Tenant project execution roles

PostgreSQL tenant tasks support bounded DML without an active backup.
Tenant DDL, backup and release execution remain open. MySQL and MariaDB
migrations no longer stall on a PostgreSQL project option. [CI on 53b3b0c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49906232625) passed all seven jobs in 0:28:57.

### 2026-12-17 PostgreSQL tenant migration ownership

PostgreSQL tenant execution includes bounded DDL, prior backup and
versioned releases. Declarative releases and database creation with tenant
mode remain open. [CI on ae87d81](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49915460903) passed all seven jobs in 0:30:59.

### 2026-12-17 PostgreSQL tenant provisioning and schema releases

Tenant mode selects the database owner for supported declarative releases
and leaves provisioning on the maintenance login. Tenant SQL report and
release check support remain open. [CI on ae87d81](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49915460903) passed all seven jobs in 0:30:59.

### 2026-12-17 PostgreSQL tenant SQL summary reports

Plan reports and CheckRelease evaluate owner membership for bounded
constant PostgreSQL projections. Other statement forms and connection
modes remain open. [CI on 73983eb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49924359544) passed all seven jobs in 0:28:16.

### 2026-12-17 InnoDB SQL summary reports

MySQL and MariaDB constant batches are eligible for plan reports and
release checks with a supported admin source. Nonconstant statements and
engine-specific release rules remain open. [CI on 73983eb](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49924359544) passed all seven jobs in 0:28:16.

### 2026-12-17 INSERT VALUES summaries

Plan reports and versioned release checks count bounded INSERT VALUES
batches for PostgreSQL, MySQL and MariaDB. Current reports supply
approval variables for direct targets. Other DML estimates and
over-limit release findings remain open. [CI on 9427d13](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49929657085) passed all seven jobs in 0:32:45.

### 2026-12-17 PostgreSQL VALUES review

The PostgreSQL review worker resolves typed VALUES on synchronized
tables. Reports and approval recognize the same literal boundaries.
General expressions and unsupported schemas remain open. [CI on 14db48e](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49935468872) passed all seven jobs in 0:35:03.

### 2026-12-17 Redis migration scripts

The task executor supports a bounded subset of standalone Redis
migration scripts. Cluster, Sentinel, general syntax, mid-command crash
reconciliation and releases remain open. [CI on f1ed09d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49942275923) passed all seven jobs in 0:32:41.

### 2026-12-17 Redis arguments and backup markers

Standalone Redis scripts support quoted and escaped arguments,
selected integer, hash, list and set operations, and backup skip handling.
Cluster, Sentinel, unrestricted syntax and reconciliation after uncertain
writes remain open. [CI on f1ed09d](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49942275923) passed all seven jobs in 0:32:41.

### 2026-12-17 Redis editor arguments

Standalone Redis reads and exports reuse the migration tokenizer
while retaining read-only command and window validation. Arbitrary
binary values and general command support remain open. [CI on 29afb2e](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49961438812) passed all seven jobs in 0:34:46.

### 2026-12-17 Release INSERT limits

CheckRelease evaluates configured INSERT limits on bounded VALUES
batches for PostgreSQL, MySQL and MariaDB. Default ReviewRun now checks
InnoDB insert operands and upsert keys. Query estimates, arbitrary
SQL and custom rules remain open. [CI on 29afb2e](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49961438812) passed all seven jobs in 0:34:46.

### 2026-12-17 Redis transactions and versioned releases

Redis migration workers support bounded MULTI, EXEC and DISCARD and
versioned file retries. Workers recheck ownership after command logging.
Cancellation before the first command matched Go. After the first
write, Rust stops and Go can continue. Late cancellation parity is
open. [CI on 02e58b3](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49967334800) passed all seven jobs in 0:28:59.

### 2026-12-17 Engine selection for plan, release and review checks

Plan workers recognize ten more engines without statement checks.
ReviewRun skips fourteen additional engines without standard reviewers.
CheckRelease emits file and target results for six engines without a
parser. Live driver support and other evaluator paths remain open.
[CI on 4465000](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/49971414852) passed all seven jobs in 0:35:30.

### 2026-12-17 Instance onboarding and Neon discovery

PrepareSampleProjectInstance handles admission on external metadata
deployments with no sample target. Neon discovery supports scoped and organization listings.
ImportInstances, provisioning, startup reconciliation,
hourly cleanup and managed embedded PostgreSQL remain open. [CI on e1cfa8c](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50003045347) passed all seven jobs in 0:33:26.

### 2026-12-17 Ordered Neon instance import

ImportInstances validates the full request, then resolves credentials
and validates and registers each entry independently. Compared local
TLS imports and failures on both servers. Live Neon and interruption
during a committed write remain open. [CI on 9fb70b3](https://github.com/devsecopslonghn/bytebase-rust/actions/runs/50008357022) passed all seven jobs in 0:36:59.

### 2026-12-17 Review ordering and blocked completion

ReviewRun now posts findings by plan specification, statement line
and priority across engines. A held comment no longer abandons a live
attempt at the scanner deadline. The worker still checks the owner and
attempt before commit. Full CI pending.

### 2026-12-17 PostgreSQL nullable updates

PostgreSQL update tasks, prior backup and restore preview support
DEFAULT and bounded COALESCE and NULLIF assignments. Full CI pending.
