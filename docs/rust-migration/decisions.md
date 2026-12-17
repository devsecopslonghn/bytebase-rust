# Decisions

- 2026-12-12: Retain React/TypeScript frontend as the compatibility client; UI rewrite
  is outside the current assumption. Full backend parity remains the goal.
- HTTP-only pilot first to establish runnable transport and a differential harness.
  Authentication/project listing follows tracing of real metadata and policy dependencies.
- Axum 0.8 HTTP routing and Tokio async runtime selected for M1 after consulting
  https://docs.rs/axum/latest/axum/ on 2026-12-12. Routing defaults require explicit
  checks (Axum GET automatically handles HEAD; source Echo registers GET only).
- Source Go toolchain is 1.27.5. Download metadata verified against
  https://go.dev/dl/?mode=json; archive checksum validated before extraction.
- Do not advertise any memory improvement until equivalent functionality is measured.
- Licensing is tracked per component using source LICENSE and LICENSE.enterprise.

- M2 token codec uses ring HMAC_SHA256 signing/constant-time verification, OS
  entropy via getrandom, SHA-256 hashing and raw URL-safe base64. Consulted
  https://docs.rs/ring/latest/ring/hmac/, https://docs.rs/getrandom/latest/getrandom/,
  https://docs.rs/sha2/latest/sha2/ and https://docs.rs/base64/latest/base64/.
  Evaluated jsonwebtoken latest and 9.3.1 Validation docs: library defaults (required
  exp, time leeway, audience checks and typed kid) differ from pinned Go refresh
  extraction. Selected a deliberately HS256-only codec with explicit context checks;
  no hand-written cryptographic primitive or signature equality comparison.
  Serde is used only for JWT JSON here, not as a protobuf JSON compatibility claim.
- Time is supplied by callers for deterministic expiry tests; mint interface currently
  accepts whole seconds. Subsecond minting and exhaustive encoding/json corner-case
  parity (case-insensitive fields, repeated fields, CR/LF in base64) are unverified.
  Token primitives remain implemented, not fully verified in the feature matrix.
- Token verification deliberately excludes store account/membership/role decisions.
  No auth HTTP handler is exposed until these real dependencies are implemented.
- Auth-derived components retain the source licensing exceptions, including any
  applicable permission-control/enterprise terms. The notices in third-party/bytebase
  apply to these ports too; this repository makes no blanket MIT relicensing claim.

- M2 metadata driver probe selected tokio-postgres 0.7.19 and deadpool-postgres
  0.15.0 after reviewing https://docs.rs/tokio-postgres/latest/tokio_postgres/ and
  https://docs.rs/deadpool-postgres/latest/deadpool_postgres/. Direct PostgreSQL
  statements avoid query-builder/protojson assumptions. SystemTime mapping preserves
  timestamptz microseconds. No schema or Go-driver replacement parity beyond the
  tested session methods is claimed. TLS and metadata pool lifecycle belong to the
  eventual server metadata owner; WebRefreshTokens accepts its configured pool.
- Test adapter pool has four connections, five-second connect timeout and ten-second
  pool-wait timeout. NoTls is restricted to the disposable local Unix-socket probe;
  production metadata TLS/configuration and request deadline/cancel semantics are
  still pending. Store methods do not create tables or run migrations.
- Refresh tokens are globally keyed by token_hash and reference globally unique
  principal.email in the pinned schema. Do not invent a workspace column; the
  Refresh service must bind subject/workspace from the signed access credential
  and recheck the real user's membership after atomic token consumption.
- Expiry cleanup exposes an explicitly transaction-owned variant so boundary
  behavior can be tested against PostgreSQL's transaction-stable NOW(). No application
  refresh rotation transaction is introduced: source consumes before later checks.

- M2 selected prost-reflect 0.16.5 serde for metadata JSON, after consulting
  https://docs.rs/prost-reflect/latest/prost_reflect/ and DeserializeOptions docs.
  Export pinned Go descriptors deterministically instead of inventing parallel
  Rust message shapes. Embedded artifact plus file manifest/provenance is in proto/;
  Go/protoc are development-only, not runtime dependencies. Source DiscardUnknown
  is reproduced. A differential failure showed alias duplicates were silently
  accepted by prost-reflect; a descriptor-aware guard now rejects duplicates.
- PrincipalResolver implements the real uncached metadata path, with real policy
  and group reads. Go oracle instantiates actual Store with cache disabled anew
  per request. TTL/invalidation/source cache behavior is still incomplete; there
  is no cached-mode parity claim. Both resolve stages read users, and the first
  lookup validates all principal metadata like source cold cache fill.
- Membership does not evaluate roles or binding CEL conditions in source
  verifyWorkspaceMembership. This port preserves that boundary; permission/CEL
  authorization must still run in its own layer before serving protected APIs.
  allUsers is accepted only self-hosted; service/workload scope uses account.workspace.
  Source group lookup errors are ignored during traversal, while bad IAM policy
  or account metadata fails the lookup. There is no permissive policy fallback.
- Source license exceptions for permission-related code continue to apply to
  principal resolution. Google protobuf and Google API/type descriptor notices
  are retained under third-party/protobuf and third-party/googleapis.

- Connect runtime selection now has executable evidence. Consulted official Rust
  getting-started/protocol docs (https://connectrpc.com/docs/rust/getting-started/,
  https://connectrpc.com/docs/protocol/) and inspected downloaded connectrpc 0.10.0
  source/Cargo metadata. connectrpc/buffa-types remain dev dependencies while
  differences are resolved. Metadata prost-reflect decoding is not assumed to prove
  buffa API serialization compatibility. No gRPC-only framework substitution.
- Prototype settings/adapter align four observed default mismatches (payload limit,
  compression, GET and charset). Unlimited probe limits reproduce Go defaults on a
  controlled fixture; no production limit policy is changed. Six error-message
  classes remain incompatible under source settings; none are silently accepted as
  final parity. Detailed evidence/gate semantics in connect-runtime-evaluation.md.
- The Connect-web smoke uses exact source lockfile package versions. Node validates
  client/protocol interaction only, not browser CORS/cookies or product workflows.

- Connect runtime is now provisionally used by one real Logout route. This does not
  resolve the six error-message classes or prove generic wire parity. The business
  slice is compared to the full source application, including real DB side effects.
  An Empty codec is wire-equivalent to source's fieldless LogoutRequest for valid
  calls; generated v1 messages/reflection and malformed-message text remain pending.
- Metadata configuration is explicit BYTEBASE_METADATA_URL with sslmode=disable in
  this slice. Startup reads and caches the existing global auth secret like source;
  there is no migration or fallback secret. Health-only mode remains available without
  metadata configuration. Production TLS/PG_URL/CLI/migration parity is unfinished.
- Logout's clear-cookie branch requires no license decision in source, so porting it
  does not introduce a hardcoded/free-plan substitute. Login/refresh duration/profile/
  license dependencies remain necessary for later auth methods. Audit DB writes and
  workload provenance are real; stdout sink/runtime config and cancellation windows
  are unverified and retained as gaps. Header parsing includes Go stdlib notice.

## Session policy / signed license dependency

Observed source validates PKCS#1 RSA license signatures before effective paid-plan
selection. Retain source dev/prod verification keys and actual PlanConfig feature data;
use ring's RSA verification plus spki 0.7.3 PEM/SPKI parsing, rather than replacing
license checks with Free-only behavior or unconditional feature grants. httpdate 1.0.3
formats cookie expiry using source HTTP-date representation. Source plan data exported
through actual Go YAML/protojson conversion; public assets/provenance live in resources.

Implemented cold setting reads and effective entitlement only. Explicitly track source
cache/singleflight, operational APIs, custom key sizes outside ring's range, Go decoder
and time-boundary gaps. Differential oracle injects an ephemeral public test key into
source Config; it does not alter signature/entitlement logic or install a signing key.
Refresh workspace discovery additionally evaluates CEL-conditioned bindings and deleted
workspace state; general auth membership alone cannot satisfy that dependency.

## CEL candidate not adopted for authorization

Observed source Refresh workspace discovery compiles/checks and partially evaluates
IAM bindings with request.time. Selected cel-core 0.5.1 for an executable dev-only
comparison after reviewing https://docs.rs/cel-core/0.5.1/cel_core/ and downloaded
source APIs. It offers typed compilation and string extensions, but measured candidate
outcomes differ in 33/134 fixtures, including a candidate-allow/source-deny timestamp
case. Do not adopt this evaluator for conditional workspace discovery or infer that
all runtime errors are residual unknowns. Preserve the source distinction explicitly.

Known differences live in a reviewed data fixture and CI reproduces the evaluation.
No policy stub, runtime Go subprocess or product FFI dependency was introduced. A
correct unknown-propagating evaluator and real scoped workspace SQL gate are still
required before Refresh integration. cel-core stays a dev dependency; source default
parser limit/cancellation and broader CEL conformance are also unverified.

## Checked partial CEL compatibility fork and workspace discovery

Implemented a local Rust fork of cel-core 0.5.1 with a distinct Unknown variant;
compiler errors and runtime failures are never converted to residuals. Original
upstream source hashes, licenses and a checked source patch are retained. The
unmodified candidate remains a dev-only baseline; the fork is a normal dependency
used by the actual conditional workspace reader, not yet a public auth route.

Measured source requires retaining timestamp location for string/arithmetic while
zero-argument standard accessors use UTC. Source duration is Go time.Duration with
signed 64-bit nanoseconds, including parsing/conversion/overflow behavior. Expanded
source fixtures exposed candidate-only map addition and dynamic string/bytes indexing;
the fork rejects them. Source expression codepoint cap is applied, with deeper parser/
AST/cost/cancellation boundaries explicitly pending before public route integration.

Workspace selection copies actual source SQL predicates and ordering, including scoped
group email or legacy ID and no policy.resource/enforce/role filter in this method.
It performs actual descriptor-validated binding/payload reads and checked conditions,
propagates metadata errors and skips CEL errors/false like Go. Four blocking CEL slots
bound CPU concurrency and return the metadata pool lease before waiting; this is an
implementation choice, not a Go-equivalent performance claim. No engine FFI adopted.

## Actual Refresh and source resource/cancellation semantics

Refresh uses the real source one-shot rotation flow and has no audit annotation,
so no audit row is fabricated. Fieldless messages use the evaluated Empty wire codec.
Metadata auth configuration is shared with Logout in src/auth/service.rs; dev/prod
license keys are selected explicitly at startup. Go full-app --ha provides cold-read
fixture semantics; cache TTL/invalidation/default runtime parity is tracked separately.

Selected CEL parser guards follow source accepted/rejected recursion/AST shapes;
flat logical expressions are balanced and repeated unary operators collapse by parity.
A dedicated 16 MiB evaluation stack handles accepted nesting within existing four
workspace CPU slots. Source IAM Eval has no configured cost budget/context, so Rust
keeps that contract rather than adding an arbitrary denial or permissive fallback.
Exact broad parser complexity/cost/extension conformance remains in scope.

The candidate transport's outer timeout changes source 500 DB context errors into
504. Refresh captures the valid timeout header before dispatch and propagates an
absolute deadline into owned DB tasks; body receipt/header corners remain pending.
pgx reports errors before asynchronous CancelRequest cleanup completes. Rust retains
the pool lease until cancellation/draining is finished or its 15-second cleanup bound,
then discards the connection, preventing cancellation from reaching another borrower.
Deterministic tests observe both a row lock and cancellation completion; they do not
claim rollback of every already-sent autocommit when a response deadline is crossed.
Four exact reviewed metadata parser diagnostics remain visible in the full-app gate;
no state/permission mismatch is normalized to pass.

## Password credential verification and source lockout

Observed getAndVerifyUser is a credential stage before deactivation/workspace/MFA/
finalization. Implement it with actual account resolution and atomic PostgreSQL
attempts rather than expose a permissive password-only Login. Source unknown accounts
consume the same five slots as wrong passwords; invalid email syntax consumes none.
Success clears only the matching PASSWORD bucket and retries once on a real error.

Evaluated bcrypt 0.19.3 against actual pinned Go crypto: its strict high-level verifier
rejected source historical markers and hash-tail bytes. Retain source hash framing,
use the Rust raw bcrypt core for computation and subtle 2.6.1 for fixed-length digest
comparison. Generation uses source cost 10/72-byte cap and interoperable random salt.
Official APIs reviewed: https://docs.rs/bcrypt/0.19.3/bcrypt/ and
https://docs.rs/subtle/2.6.1/subtle/trait.ConstantTimeEq.html. Source Go BSD notice is
already retained. Full arbitrary malformed salts/framing are explicitly pending.

Password CPU work holds one of four blocking slots. This is an implementation choice,
not equal latency/memory evidence; no arbitrary valid-cost cap is introduced. Credential
request cancellation/context, caches and full Login restriction/MFA/provision/response/
audit integration remain required. The completed credential probe is development-only;
no Go runtime helper or user-identity success stub was added to the application.

- MFA completion uses existing ring HMAC_SHA1_FOR_LEGACY_USE_ONLY for the source
  OTP protocol, subtle equality and data-encoding 2.11.1. Consulted official
  https://docs.rs/data-encoding/2.11.1/data_encoding/struct.Specification.html;
  evaluated against pquerna/otp v1.5.0 on fixed and real clocks. Base32 library
  concatenated padding is more permissive than source, so the adapter rejects
  additional encoded data after padding, preserves source byte-padding order,
  simple uppercase and noncanonical trailing-bit acceptance. OTP source Apache
  license/attribution retained under third-party/pquerna-otp.
- The port follows actual source Login challengeRecoveryCode, which uses
  read/replace UpdateUser, not the atomic ConsumeRecoveryCode used by other
  source paths. Observed two overlapping successful spends under real row locks
  are retained and explicitly documented. No single-spend or concurrent factor
  revocation guarantee is advertised. An intentional stronger semantic change
  requires a separate reviewed decision, not an undisclosed migration difference.
- Narrow recovery-MFA replacement owns its SQL transaction and validates RETURNING
  metadata before commit, preserving the source failure boundary and pending-field
  reset. It is not a general UpdateUser port. Credential success is separate from
  downstream workspace/type/deletion/license/restriction/session/audit admission;
  no public Login is served until those real dependencies are integrated.

- Login workspace selection reuses conditional WorkspaceStore rather than token
  membership admission, because source FindWorkspace evaluates binding conditions
  and active workspaces here. Preference is validated, not trusted. Empty end-user
  result remains empty until real invite/singleton provisioning is implemented.
- SA ownership follows direct cross-workspace GetServiceAccountByEmail semantics,
  simple lowercase without trimming and all source column decoding. Deactivated
  credential rejection belongs before this helper in actual Login. Source creation-
  timestamp tie ordering and read snapshots are not silently strengthened. One
  measured malformed-workspace diagnostic remains a documented parser difference.

### Login verification codes, 2026-12-12

At 746a8d4 the executable authenticateEmailCodeLogin checks DisallowSignup for
self-hosted onboarding even though the comment above says only AllowEmailCodeSignin
matters. Follow the executable branch. The same source verifies a login code
by reading it, checking expiry and HMAC, and conditionally deleting the matching
row. Deletion failure is ignored. This preserves the Go behavior and does not
guarantee single consumption under overlap or a storage failure. Credential
changes have a distinct atomic ConsumeEmailVerificationCode path. Do not reuse
the Login helper to authorize credential changes. The onboarding password is
32 random bytes, hashed by a bounded blocking worker using cost 10 and Go's
bcrypt 2a serialization. It is never sent to the user or logged.

### OIDC discovery before authentication

Use reqwest 0.12.28 with rustls native roots and gzip for discovery.
The [client builder](https://docs.rs/reqwest/0.12.28/reqwest/struct.ClientBuilder.html)
allows the Go custom transport's direct requests and three-second total timeout.
Construct a client per miss. Only a stored provider can opt out of certificate
verification. TLS modes never share results. Cache a public endpoint or failure
only, keeping provider credentials, remote error bodies and issuer URLs out of
diagnostics. Retain rustls rejection of a truncated TLS stream, even though
the Go fixture accepted an unframed response closed without close_notify.
The differential permits only the missing endpoint in that specific case.

### Generated authentication messages and HTTP bindings

Use [buffa-build](https://docs.rs/buffa-build/0.9.2/buffa_build/) 0.9.2 with
a precompiled descriptor set. This matches the buffa types expected by the
current connectrpc runtime. Scope the acronym lint exception to the generated
IdentityProviderType enum to preserve the source OIDC and LDAP spellings.
Project provider data into generated v1 types, never a generic config object.
The two pinned password restriction messages have identical fields 1 through 7.
Decode the store message bytes as the generated API type. Recheck this mapping
when the source revision changes.

REST calls use the same service method. Parse query pairs with
[form_urlencoded](https://docs.rs/form_urlencoded/1.2.2/form_urlencoded/fn.parse.html)
after validating escapes and semicolon separators. The generated Go scoped
binding uses the path parameter alone. Keep REST numeric errors separate from
Connect string codes and its POST-only middleware.

### Login request validation and caller identity

Read the ten string constraints from the pinned descriptor options once.
Check password bytes separately from Unicode scalar counts. Generate the
structured error using the source buf.validate.Violations descriptor and
compare both debug JSON and encoded detail. The generated State enum keeps
the protobuf spelling with the same narrow acronym exception as provider type.
The validator is specific to Login. Other rule families still require work.

A malformed authorization header is rejected before Login audit. Invalid
credentials in a well-formed header on this public RPC leave the caller
anonymous. A verified caller supplies the workspace context, original audit
identity and optional federated actor. Preserve IDP precedence and reject
unavailable provider operations explicitly to prevent a fallback to a local
password. Actual OAuth2, OIDC and LDAP sign-in are outstanding.

### REST authentication gateway

REST uses strict field names and the Connect handlers share the actual
credential, validation and session logic. Use serde_json raw spans to retain
duplicate keys and Unicode positions. Resolve names through the pinned v1
descriptors and apply the Go server's byte edit-distance suggestion rule.
This decoder supports the three session request schemas only. Both empty
request types are exported alongside Login. Other field kinds require more work.

Keep the real request's user agent and peer context in REST audit data. The Go
gateway's internal transport reports grpc-go/1.85.1. The differential verifies
each value separately and saves both raw audit records. The Rust gateway
currently bounds the buffered REST request at 4 MiB. This implementation choice
is unverified for oversized payloads, including heavily padded JSON. Malformed
JSON outside the tested cases, multipart handling and deadlines remain open.

## OAuth2 Login

Resolve BYTEBASE_EXTERNAL_URL at startup as the deployment override for Go's
external URL option. Fall back to the provider workspace profile. Exchange
codes through a dedicated reqwest client with proxy discovery disabled and
the stored TLS mode. Limit each request to 30 seconds. This deadline and
sanitized errors for transport failures and unexpected provider bodies may
differ from Go. Avoid recording upstream tokens, codes and response bodies.

Use phonenumber 0.3.10 for international phone validation. Metadata versions
may produce different results at the edges. Share user insertion with email
signup while retaining distinct random password inputs and workspace titles.
Preserve the source order of membership writes and reactivation checks. A
failed reactivation does not imply rollback of earlier independent writes.

## OIDC Login

The login page caches only authorization endpoints. Login follows
backend/plugin/idp/oidc/oidc.go and coreos/go-oidc v2.5.0 with separate
discovery, token exchange and JWKS verification for each request. Use
[ring](https://docs.rs/ring/latest/ring/signature/) for RSA, P-256 and P-384
and [RustCrypto p521](https://docs.rs/p521/0.14.1/p521/ecdsa/) for ES512.
Only use keys fetched through issuer discovery. Restrict JWK use and algorithm
when specified. Reject unsupported critical headers. The configured issuer
must match the discovery document. The API passes an empty expected nonce.
Validate the token before calling UserInfo and fall back to verified ID
claims if that call fails.

Follow [OIDC Core section 5.3.2](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)
for subject binding. Require a nonempty ID token subject and ignore UserInfo
overrides with a missing or different subject. This deliberately tightens the
pinned Go plugin's merge behavior. The Rust tests exercise both conditions.
Other differences include 1 MiB limits on discovery, JWKS, token exchange
(including OAuth2) and UserInfo, 30-second per-request deadlines, compact
JWS only, a 2048-bit minimum RSA key size, and sanitized diagnostics.
Signed UserInfo retries a failed key lookup once without Go's cache-expiry
optimization. Distributed claims and live-provider behavior are unverified.

The source performs independent payload updates per group. Preserve order
and partial writes on failure. Rust reads memberships from PostgreSQL without
a process-local IAM cache. Go's ReloadCache error path remains unverified.

## LDAP Login

Use [ldap3 0.12.1](https://docs.rs/ldap3/0.12.1/ldap3/) asynchronously
with tls-rustls-ring. Retain the source's plaintext mode for unspecified
security protocol, StartTLS on port 389 and LDAPS on 636. Custom ports
take precedence. Use the system trust store by default. The library's
built-in verification bypass lacks Ed25519 in its advertised schemes.
Only for the persisted skipTlsVerify option, bypass certificate chain and
hostname checks while verifying handshake signatures with the same Rustls
ring provider. Rustls 0.23.49 marks that provider deprecated because it
lacks post-quantum key exchange. The local allowance is scoped to its
constructor. Revisit provider choice together with reqwest and ldap3.

Keep a 30-second bound over LDAP operations. Reject empty user passwords
before submitting a user bind. Treat zero entries and rejected user binds
as invalid credentials, while service credentials and search failures are
internal. Connection and TLS diagnostics are shorter than Go's. Uncommon
LDAP result descriptions, malformed entries and non-UTF-8 mappings have
limited coverage. No external directory or production credentials are used.

## Password Signup

Preserve the order in AuthService.Signup. Reject SaaS before workspace and
account lookup. A self-hosted deployment announces its singleton workspace
before evaluating policy. If the first successful signup creates a workspace,
the audit interceptor falls back to the workspace in LoginResponse. The
resource field keeps the submitted email while the account uses the normalized
address. Signup never returns the access token in the body.

Read string limits from the pinned descriptor. Password maximum and policy
minimum both count UTF-8 bytes. Email and title maxima count code points.
Use the existing bounded bcrypt workers and Go-compatible cost 10, version
2a. Membership, principal and refresh session writes commit in that order.
A subsequent failure can leave the earlier writes in place, as observed in
the Go server. Keep those effects visible in the regression suite.

## Preserve SwitchWorkspace side effects

Follow switchWorkspaceInternal. Attempt to save lastLoginWorkspace before
checking the web cookie, retaining other profile fields. Profile write failure
is nonfatal. Consume the old row before owner validation. A mismatch or a
subsequent insert failure leaves the old session consumed.

With valid access credentials, Go accepts an expired refresh row for a switch
and issues target access. Preserve the past expiry on the replacement row
and Max-Age=0 on its cookie. Ordinary Refresh rejects expired rows. Only Go
zero time triggers a fresh target duration. Track this behavior for security
review before changing the contract.

## Workload identity claim matching

Follow backend/plugin/idp/wif/{subject,github,wif}.go. Revalidate stored
patterns even for providers with a different declared type. Test direct
subject equality or trailing-star prefix first. GitHub claim fallback may
bridge named and ID-qualified subjects. Enforce every configured owner and
repository ID and retain the ref constraint. Allowed audiences use exact
comparison after skipping blank configuration entries.

## Workload identity signatures

Restrict workload tokens to RS256 and ES256. Match go-jose v4.1.9 tryJWKS
by requiring a key ID and selecting the first matching key. Keep the shared
Rust verifier's stricter JWK use and algorithm checks. Go selects by ID alone.
Validate numeric dates but follow ValidateToken in enforcing only expiry,
with equality accepted. Future iat and nbf remain a compatibility concern.
The 1,024-byte subject limit applies after pattern matching.

## Workload key retrieval

Keep Go's 15-minute cache lifetime and retry failed loads. Bound the Rust
cache to 256 entries. Restrict key shapes to RSA (2048–4096 bits by encoded
length) and P-256 for the supported algorithms. Signature verification checks
the actual key. Rust also checks resolved addresses, disables proxies and
redirects and applies a 30-second total timeout. These stricter limits can
reject configurations accepted by Go.

## Exchange audit

Announce the stored workspace before testing whether the workload is active.
Preserve the original request email as the audit resource. A successful
exchange attributes the event to the workload and its verified issuer and
subject, even if a user credential accompanies the request. Failures retain
the optional caller. Construct audit request and response from allowed fields
to exclude both tokens. The cached issuer test uses a Go source overlay and
a Rust test-only server. Neither production binary exposes key injection.

## Password reset order

Follow verifyEmailCode and ResetPassword. A correct code is consumed before
policy checks and password storage. The conditional delete is best effort
and separate from the read, so concurrent redemption remains a risk.
After the password commit, revocation failure leaves prior sessions intact
and still returns success. Clear PASSWORD attempts independently and preserve
MFA attempts. Do not use a caller workspace as an audit fallback for reset.

## SMTP delivery

Use the locked Tokio I/O, tokio-rustls and native roots for the SMTP client.
Keep the existing ring provider with certificate validation. HMAC and MD5
implement only the legacy CRAM-MD5 challenge. No additional package versions
were needed. Cap parallel deliveries at 32 and total wait at 30 seconds.
Reject header line breaks and refuse unencrypted LOGIN off loopback. Go
allows LOGIN on plaintext connections. Avoid echoing upstream SMTP text in
errors. The verification sender currently supports a single recipient and
plain text. General HTML mail and multipart delivery remain open.

A login send spends a deployment budget slot before the cooldown check.
Reset sends are silent for unknown users and failures. Construction failure
leaves the cooldown record. Delivery failure conditionally deletes the same
code hash so a retry can proceed without removing a newer code.

## Actuator settings

Keep the MCP capability number even for values unknown to the generated
client. Missing MCP configuration defaults to READ_WRITE. Unreadable values
omit the whole field. Read AI settings separately and fail closed on decode
errors. Only return booleans, feature names and resource references for
sensitive settings. Default project selection prefers default-{workspace}
including archived records, then legacy default, then the derived ID.

Build metadata uses BYTEBASE_VERSION and BYTEBASE_GIT_COMMIT at compile time
with development and unknown defaults matching an untagged Go build.
Self-hosted sample references support stored setups and legacy instances.
Embedded sample creation and the configured SaaS sample manager are pending.

### Project list comparison boundary

Use the authorized Go HA RPC as the oracle for a Rust read path against a
separate clone. Keep the Rust route closed pending workspace permission
checks. Compare malformed token failures by status and decoding stage,
retaining both diagnostics because Base64 errors and protobuf whitespace
vary by runtime. No equivalence claim for arbitrary CEL or corrupt metadata.

### Workspace roles and custom role scope

Generate resources/roles.json from store.PredefinedRoles in the pinned Go
module and verify drift in CI. Prefer these definitions over database roles.
Read custom roles with both workspace and resource ID on every lookup.
In the synthetic policy fixture a second workspace refers to the first
workspace's custom role. After the first lookup, Go GetRoleSnapshot uses
only the role ID as its cache key and ListProjects returns 200 for the
second workspace. Rust deliberately returns 403 in both deployment modes.
Keep the stricter scope and the two reviewed differences in the evidence.
The fixture writes policies directly. It does not establish whether the
Go policy API permits this state.

For SearchProjects, batch policy reads over the exact page IDs in place of
Go's per-project snapshot lookups. Never fill a partially visible page
with later rows. No equivalent cache freshness or timing claim. Errors
while decoding a policy in the batch use a shared internal failure message.

BatchGetProjects uses one project query and one webhook query for the
distinct names. Permission denial lists use sorted project names because
Go iterates a map. The mixed-grant test checks the original message against
the returned resources before comparing sorted sets. Error precedence for
multiple invalid names and malformed instance or database paths remains
unverified. No project cache is shared across workspaces.

### CreateProject behavior

Preserve the source's resource ID pattern, including one-letter IDs, and
its users/ prefix for initial ownership. Only the API converter's selected
settings are stored. In particular, valid issue labels are checked but
omitted on create. A missing project with a valid ID returns the Go internal
error without panicking. ACL refusals before the handler write no audit
row. Optional stdout streaming is still open. The differential excludes
latency, generated IDs, timestamps and request metadata from comparison.
Malformed REST JSON diagnostics, multiple simultaneous label errors and
non-user ownership have no parity claim.

For restoration, mirror the separate update and reload in the Go service.
A read failure after a successful write can still fail the RPC. No claim is
made about concurrent archive or purge operations racing with restoration.
Keep failed permission checks outside stored handler audits.

### SharePoint URL handling

Check the explicit port and decoded dot segments before any browser-style
normalization. A conventional URL parser may drop a default port or collapse
the path first. Preserve the distinction between literal path plus signs and
form-encoded query spaces. Invalid UTF-8 octets, scoped IPv6 and unusual
authority forms remain outside measured coverage. A normalized URL must
still be resolved through the workspace Graph client before persistence.

### Graph resolution verification

Use a Go test overlay to supply a synthetic bearer token and local endpoint
to the pinned Graph client. The matching Rust test overrides endpoints only
inside the test binary, including a local Entra form exchange. Production
redirects are disabled to keep credentials on the configured origins.
Compare delay schedules with injected clocks and no real backoff sleeps.
Three invalid response bodies compare the decoder failure stage because
serde_json and encoding/json use different diagnostics. The Rust token
exchange has no Azure SDK discovery or tenant environment overrides.
Live Entra, SDK retry parity, upload and reconciliation remain open.

### UpdateProject admission and masks

The Go ACL lookup returns 404 for missing projects before the handler can
take its allow_missing create branch. Preserve that observed RPC behavior.
REST query mask paths use protobuf field names. Connect JSON converts
lower camel case according to FieldMask rules. An unencodable audit request
uses the Go fallback marker so the handler can return its own error.
The free-plan export denial and clearing a destination were tested through
the API. The paid-plan path through live Entra and Graph remains unverified.

### Managed samples during project purge

The Go sample managers can clean external resources before metadata deletion.
Until Rust implements that lifecycle, it rejects purge of projects referenced
by an undeleted sample setup. The guard checks the self-hosted instance list
and the SaaS project field before deleting any descendants. Ordinary archived
projects use the same transaction order as backend/store/project.go.

### CEL in project IAM responses

Use the pinned google.type.Expr and google.api.expr.v1alpha1 syntax messages
for Connect JSON and binary responses. Keep the generated oneof names
unchanged. The encoder covers the documented project member predicates.
General CEL constructs including comprehensions, map literals, optional
selection, indexing and ternaries remain incomplete. Unsupported trees
return an error. Invalid expression diagnostics and deep trees still need
differential checks. This conversion does not grant permissions.

### Policy write compatibility

A missing etag permits replacement. A mismatched etag aborts the write.
As in Go, two writes in one millisecond can share a version. The contention
fixture sets an older version before racing two clients. A role or expiry
rule introduced after a grant does not prevent preserving that grant.
Rust rejects conditions it cannot render before commit to avoid storing
an unreadable policy. Go converts the response after commit. Full CEL
syntax, parse diagnostics and SaaS-specific writes remain open.

### Webhook URLs and update masks

Use exact provider hosts except for the four Teams domain families.
Google Chat also requires HTTPS, a space message path, key and token.
Rust rejects ambiguous authorities and backslashes before URL normalization.
The update handler accepts notification_type in the singular as in Go.
A REST PATCH body containing name without an explicit mask infers a name
update, which both handlers reject. Mutation tests use synthetic destinations
and make no deliveries.

### Test notification transport

Use a three-second timeout matching the pinned provider clients. Rust also
disables redirects and limits response bodies to 1 MiB. This keeps outbound
requests within the validated provider and bounds allocations. The Go
clients can follow redirects. Transport diagnostics, malformed provider
responses and Unicode transliteration in generated links are not fully
equivalent. No live provider received a test notification. General event
delivery, retries and application-based direct messaging remain open.

### Workspace name and authorization scope

The pinned UpdateWorkspace handler echoes the requested workspace name but
selects the write target from the authenticated context. Retain that
behavior and check all stored workspace rows after each operation. A named
self-hosted GetWorkspace is public, including for callers outside the named
workspace. The response exposes branding only. GetIamPolicy rejects an
explicit workspace mismatch. A project role alone never grants a workspace
permission in Rust.

### Exercise licensed writes with disposable signing keys

For the directory sync fixture, generate a fresh key pair in the Go oracle
and use its public key in a Go build overlay and a Rust unit-test server
bound to loopback. Both routers still verify the signature and plan.
Production binaries use their embedded keys. Check free-plan failures
against both release servers. Save only case labels, status and audit
presence for this suite. The digest comparisons run in memory.

### Reuse the locked IAM row for seat checks

An unversioned request can become a seat increase while it waits for
another writer. Compare a proposed over-limit membership against the
committed policy found after acquiring the Go advisory lock. Use the same
database connection for the previous membership lookup to avoid exhausting
the pool with waiting writers. Keep notification failures independent of
the committed mutation.

### Preserve the order of membership changes on leave

The Go handler commits group removal before the IAM patch. An IAM write
failure can therefore leave the group change in place. Keep this observable
behavior and cover both failure points separately. A successful leave of a
different workspace preserves the caller's current session.

### Bound the risk of duplicate refunds

The Go cancellation helper can proceed to a different charge after a refund
error. Rust continues after a definite invalid request rejection. An uncertain
response, including a successful HTTP status without a matching refund amount,
stops the refund loop to avoid applying the same credit twice. Refund POSTs use
a deterministic idempotency key. The Rust client uses a 30-second timeout and
does not reproduce SDK retries. These are intentional differences. Live billing,
network retries and reconciliation still require validation.

### Preserve role upsert authorization

The React role store sends UpdateRole with allowMissing and an explicit
three-field mask. Check both update and create permissions before entering
that handler. Create and update enforce the plan feature. Delete checks
references even after a downgrade. Keep the Go spelling of built-in role
errors for clients that display server messages.

### Match user lookup visibility separately from login admission

The pinned SaaS principal query matches direct users and allUsers without
evaluating binding conditions or expanding groups. A group-only member can
therefore be absent from a direct lookup. Self-hosted lookup includes
principals that have yet to receive a workspace binding. Keep this distinction
in the read query and retain caller authorization on both deployments.

### Account listing

Keep the account CEL translator separate from the project translator.
Share the bounded parser, literal types and LIKE escaping. Only fixed
column names and generated parameter positions enter the SQL. Preserve
the pinned Go store's project scope even inside an OR expression.
Order by creation time and principal ID to break ties after bulk imports.

### User deletion and restoration

Mirror the two different membership checks in the pinned user service.
The remaining-admin check accepts an active end user under a direct,
group or allUsers admin grant and ignores expiry. Restore evaluates
binding conditions before counting seats. Keep workspace IAM and group
rows intact during soft deletion. The release fixtures compare both status
transitions and normalized audit records.

### Administrative creation

Check automatic membership capacity only when the workspace policy
contains allUsers. Reuse bounded bcrypt workers for supplied and
random passwords. Rust checks capacity before hashing and Go checks
after hashing. Neither stores a new principal if the seat check fails.
Phone parsing uses the existing Rust phonenumber dependency. Exhaustive
country metadata parity has not been established.

### User updates

Preserve the Go order for administrative password resets. Check the
workspace policy and reject password reuse, hash with bounded workers,
revoke the target's refresh tokens and then write the principal. These
last two operations are separate. A failed principal write can leave
sessions revoked. Self-service password changes require ChangePassword.
The SaaS self-only response remains informational in the audit log,
while permission-check failures produce warnings.

### Email reference migration

Follow the pinned Store.UpdateUserEmail transaction across workspaces.
Keep the exact quoted saved-query member matching for addresses that
contain SQL pattern characters. Preserve unrelated JSON fields and the
order of array entries. This route retains Go's CreateUser wording in
the SaaS refusal. The resource parser validates the old address prefix.
Domain and end-user restrictions apply to the new address.

### Reauthentication mail

Keep authenticated reauthentication separate from public login and reset
requests. Surface delivery failure and remove only the failed digest.
The differential asserts the exact Go and Rust SMTP 554 responses and
audit messages separately before comparing the other fields. Rust keeps
the SMTP status and omits upstream text under the SMTP decision above.

### Password changes with credential proof

Check reuse only after proof verification. Clear a proven attempt before
checking reuse. A one-time proof stays spent if the requested password is
then rejected. Keep administrator resets separate because their authorization
and session revocation order differ. In the concurrent recovery-code test
only one request succeeds. Depending on claim order, the losing attempt
can precede the winner's clear or remain recorded afterward.

### Keep pending factor changes separate from active credentials

Merge pending fields into the principal JSONB column so login continues
to use the current factor until confirmation. Guard promotion with the
pending timestamp in the database update so a superseded confirmation
cannot overwrite a newer enrollment. Keep secret material out of audits
and comparison artifacts. Accept protobuf Timestamp strings in REST
bodies and decode them through the descriptor.

### Limit service key exposure

Use the existing bounded bcrypt workers for the generated service key.
Remove any submitted key from audit requests and take the generated key
out of the result while serializing the audit response. Restore it only
for the caller. List and lookup queries select public fields. Compare
database timestamps against responses on each server independently so
the test detects precision loss without requiring synchronized inserts.

### Normalize workload configuration before validation

Trim issuer URL, optional JWKS URL, every audience and the subject pattern
before validating and persisting. Reuse the exchange subject rules and
HTTPS endpoint checks without making outbound calls. The Rust URL guard
also rejects userinfo and additional nonpublic addresses, a stricter
boundary than the pinned Go write validator. The synthetic tests use
reserved hostnames. A wildcard project authorizes at workspace scope, so
its failed creation audit uses the workspace parent and retains the
submitted resource.

### Group visibility

Follow backend/api/v1/group_service.go for custom read authorization.
A single forbidden read includes the permission detail. Batch reads map
forbidden and missing entries to the same not-found response. Preserve
the legacy SCIM ID fallback and use the ID to break pagination ties
between groups without email addresses, as in backend/store/group.go.

### Keep group renames atomic

Read the previous email under a row lock, then update the group and saved
query bindings in one transaction. Bind complete quoted member values to
avoid partial matches. Restrict the rewrite to projects owned by the group
workspace. Resolve the group by ID when it has no email. Other workspaces
can use the same email independently.

### Separate provider administration from sign-in information

The administration view includes field mappings and configuration but
excludes client secrets and LDAP bind passwords. Its list requires a
workspace parent and never falls back to global sign-in providers.
Keep the Go protobuf oneof names in generated Rust. The Clippy exception
for repeated Config suffixes applies only to this generated oneof.

### Preserve administrator settings on edits

An empty OAuth2 or OIDC client secret or LDAP bind password retains the
stored value during config replacement. Redact sensitive fields on
requests before audit serialization, including rejected requests. Follow
backend/api/v1/audit.go by skipping only successful validation-only
creates. A failed validation still produces an audit entry.

### Restrict implicit credentials for provider connection tests

The Rust test handler requires fresh credentials when connection settings
change. With omitted credentials, it checks the stored protocol and
destination, including TLS settings, before contacting the provider.
The pinned Go handler does not make this additional comparison. This
difference applies to connection tests. The local fixtures use synthetic
credentials and loopback servers only.

### Sheet boundaries

Keep the Go SHA-256 storage format and per-project grants. The Rust write
holds a shared project lock during insertion to serialize with archival.
Rust rejects non-UTF-8 content and missing nested sheets as invalid arguments
before insertion. These cases may differ from Go database or panic errors.
The REST body limit for sheet writes is 64 MiB. Larger payloads remain
unverified. Compare multi-parent audit records by parent because Go does
not guarantee insertion order.

### Query history scope

The Rust GetQueryHistory query requires the project to belong to the
active workspace in addition to matching the creator and project. The Go
handler checks the latter two after lookup by ID. Keep this extra scope
check explicit and test it separately. The list RPC remains excluded from
MCP per the source annotation. MCP support remains open.

### Audit time bounds

Use database time for both pagination and rolling TEAM retention. Go
derives retention from the application clock. Clock skew or time zone
changes at the seven-day boundary could differ. A page token pins the
upper time bound only. It does not promise a transaction snapshot across
requests. Test continuations on the opposite implementation to check wire
compatibility without requiring synchronized first-page timestamps.

### Audit export formats

Use rust_xlsxwriter 0.105.0 with default features disabled in place of
Excelize for the single-sheet audit table. Compare cell values, worksheet
name and absence of formulas. The ZIP representation and styles may differ.
Rust uses one space between protobuf status fields. Go prototext varies
spacing by build, so the fixture normalizes only the observed extra space
between code 3 and its message. Arbitrary nested status details and very
large UTF-16 cells remain unverified.

### Scope of saved query permissions

For project-wide checks inspect the checked CEL reference map before
evaluation. A condition may restrict request time. A reference to a
database, table, schema or environment makes a binding ineligible even
inside a macro. Existing general IAM checks keep partial evaluation.
Star changes use one PostgreSQL statement with a scoped target and
idempotent insert or delete. Simultaneous project deletion and revocation
during an in-flight star request remain unverified.

### Hidden policy denials

Keep the same not-found response for an absent saved query and an
unauthorized policy edit. Carry the denial marker separately for the audit
warning. Project IAM policy deltas continue to use the service data field.

### Match folder boundaries literally

Use PostgreSQL starts_with on the normalized source plus a slash.
Percent and underscore are literal folder characters. Equal paths are
a no-op and moving into a descendant is invalid. Follow the pinned Go
move handler's project resolution without adding an active-project
filter to the move statement. Object editors cannot delete a query
or replace its sharing policy on the strength of that binding alone.

### Preserve full content on ListSavedQueries

A list grant can cover statements the caller cannot retrieve via Get.
Keep full content on this path, including statements over 2 MiB. Accept
unknown creator emails as filters returning no matches. Discovery uses
its own permission and creator resolution rules.

### Separate discovery from governance

Reuse the same member names for direct reads and discovery. Search
resolves creator emails against the principal table and returns a
preview with the original byte count. Folder search excludes root
and rejects title substring filters. Only the path segment identifying
the saved query contributes to a name filter, while the request parent
and workspace constrain every SQL result.

### Keep database references soft on autosave

Check new links against the active database and instance in the project
and workspace. Require project-qualified names only for project-scoped
instances. Skip revalidation of an unchanged link so an unrelated edit
can still succeed after a database transfer or deletion. Clearing the
link removes only the database key. Keep database clock ordering for
updates and the Go behavior of returning the full saved statement.

### Keep wire IDs separate from evaluator IDs

The service expands collection macros after assigning IDs to the call
and its arguments. Synthetic accumulator nodes therefore follow the
original IDs. Group tracking is opt-in so existing condition evaluation
continues to use its original parser path. Unsupported comprehension
deparsing returns a stable error without copying a Go memory address.

### Preserve review tags on archived projects

The Go review converter passes ShowDeleted false, but GetProject
overrides it and returns archived projects. The Go comparison confirmed
their inclusion. Keep these references until the project or tag disappears.
Rust orders resources by name. The Go store has no explicit tag ordering,
so broader ordering compatibility remains open.

### SQL review creation defaults and deletion

Use the database default enabled=true on create, including allow_missing.
Deletion removes the configuration before clearing matching references on
enforced TAG policies in its workspace. Rust updates matching tags in one
statement. The Go implementation writes each matching policy separately,
so a failure partway through cleanup can leave different partial state.
Use the existing locked regex crate for naming patterns. Rust and Go RE2
diagnostics and supported syntax can differ outside the tested subset.

### Defaults and enforcement on organization policy reads

Keep the Go fallback for rollout policies on environments and the default
review rule set on workspaces. A project without its own review policy
returns a missing row. Get includes disabled policies. List requires
show_deleted to include them. Use resource and type to order the Rust
results. The Go store does not specify a portable ordering.

### Delete stored policies independently of effective defaults

GetPolicy can synthesize rollout and review rules. Using that path to decide
whether to delete would report success for absent rows. For a denied caller,
check existence before returning the permission error to preserve Go error
ordering. For an authorized caller, DELETE RETURNING checks existence and
removes the row atomically. A concurrent second deletion can therefore return
NotFound where Go's separate lookup and uncounted deletion could both succeed.

### Policy update masks and audit encoding

The gateway passes explicit REST field mask paths as supplied. Connect
JSON converts lower camel case to protobuf field paths. An explicit REST
path such as rolloutPolicy fails with InvalidArgument in Go and cannot
be encoded as a protobuf field mask in audit JSON. Keep the Go audit
placeholder in this case and validate the original path in the handler.
The SQL update preserves unselected columns even if another writer has
changed them since the permission and validation reads.

### Database group previews and persistence

The TEAM feature check applies to create and update. Existing groups remain
readable and removable on the free plan subject to project IAM. For
validateOnly, evaluate the submitted expression and return full matches
without inserting a group or recording a mutation audit. For writes,
follow the Go store's order of persistence followed by matching. A runtime
CEL error during rendering may therefore follow a committed change.

### Catalog ownership during replacement

Lock the db_schema row before its db row to match the Go write order.
Recheck workspace, database project, instance ownership and deletion
before replacing config. If an ownership change invalidates the previously
authorized target, Rust returns NotFound. Go locks database ownership
but its catalog update callback ignores the resulting owner. A concurrent
transfer can therefore produce a different outcome. The ordinary update
path keeps the source rule that a schema with an empty name is accepted
only if such a schema exists in current metadata.

### Follow observed instance role and history reads

Go accepts unused paging and refresh fields on instance role requests.
Use cached metadata and avoid a live connector call. A soft-deleted
workspace instance remains addressable. An archived owning project blocks
resolution. Changelog filters use the Go fallback of DONE for unknown
status names and reject a false snapshot predicate. Stable ordering uses
the resource ID as a tie breaker even for entries created simultaneously.

Match the Go revision batch commit boundary. Validate parents, dotted
unsigned versions and project sheet references across the batch first.
Resolve task runs and release files per item and commit each insert
independently. A late link error preserves earlier inserts. Deleting a
missing revision succeeds.

Keep release contents immutable. UpdateRelease returns the upstream
Unimplemented error after IAM and records the failure. Persist files in
numeric version order while preserving input order and computed hashes
in audit metadata. Strip inline SQL even on validation failures. A release
ID can collide across trains, so resolve the ID before updating state.
PostgreSQL supplies IANA timezone data for rendering train names. Its
alias support may differ from Go's timezone database.

Keep the public grant status and filter status separate. For example,
an expired active grant still reports ACTIVE and its original expiry.
Manual activation preserves the stored TTL. Revoke tests the stored ACTIVE
status in the update itself. A missing grant produces the upstream wrapped
internal error on activation and NotFound on revocation.

Test license changes with short-lived synthetic credentials and isolated
test binaries. Verify the stored license inside the test only. Evidence
records public subscription fields and sanitized audit data. Use Go's
empty license behavior to return the workspace to FREE. Deliberately
keep unrelated SYSTEM fields intact on write.

Compare settings lists sorted by resource name because the Go store does
not specify an order. Keep the console's semantic type salt behavior.
MCP salt removal must be applied when MCP sessions are integrated. Use a
loopback SMTP receiver and a synthetic password to exercise delivery and
stored-password fallback without contacting external recipients.

Use a single row-locking path for masked setting changes. The source
locks AI and SharePoint rows and performs a separate read and upsert for
email and MCP. Serializing these Rust writes also protects an omitted
SMTP password against stale reads. Preview requests return the source
projection and skip audit. The request audit excludes supplied credentials.
Concurrent email and MCP update ordering remains unverified.

Honor the protobuf validateOnly contract for environment removal. In
the pinned Go setting_service.go, assignment cleanup runs before the
preview return. Rust preserves the instance and database assignments on
preview. The verifier checks the difference explicitly and restores the
fixture before comparing committed writes. Keep assignment changes atomic
with setting writes in Rust to avoid partial cleanup if persistence fails.

Use explicit workspace profile mask paths to keep output-only fields and
the directory sync token outside the write surface. Persist logging flags
as profile data. Runtime changes to debug logging and audit stdout still
need the corresponding process-level hooks. URL parsing uses the existing
Rust URL library. Unusual escaping and malformed URL diagnostics require
further comparison against Go net/url.

Keep the authorization and validation order of the pinned settings API.
Semantic type changes reject reserved IDs and enforce UTF-8 byte limits
on substitutions. Preserve the caller-visible MD5 salt for authorized
ordinary setting responses and remove it from stored audit events and
test evidence. MCP-specific reads and confirmed writes remain separate
work. Approval condition compilation follows the source's variable
declarations without adding a boolean result requirement. The verifier
normalizes build-dependent spaces only between protobuf template fields
in the blank-role diagnostic.

Use fixed messaging endpoints and reject redirects for credential
validation. Keep WeCom query secrets out of diagnostics.
The pinned DingTalk provider constructs its mobile lookup request
before updating the local URL with access_token. Rust includes the
token on the lookup request and the paired receiver checks the two
different query strings. DingTalk validation sends a test message as
in the source. Only loopback fixtures received messages during tests.
Provider caches, retry behavior, unusual failures and real integrations
are outside this evidence. Rust bounds network waits and response bodies.

Exercise AI adapters against a synthetic HTTP receiver that records the
provider request without credentials. Verify both possible wire orders
for the two ErrorInfo metadata map entries and validate generated Gemini
UUIDs before comparison. Disable redirects to avoid forwarding configured
provider credentials. The Rust client bounds calls at 120 seconds and
responses and expanded Claude tool metadata at 16 MiB. The pinned Go
client has different redirect and size behavior. Malformed provider
responses, transport diagnostic strings, large payloads, exact opaque
metadata formatting and live provider compatibility remain unverified.

Preserve ordered batch reads, including duplicates, and hide denied
databases behind NotFound on batch requests. Single lookups keep the
permission error. The implementation currently looks up each requested
row separately. Large batches and concurrent changes need more testing.
Allow the shared Credential suffix on generated DataSource.iam_extension
variants to retain the protobuf names. The response converter uses an
explicit list of public fields. Tests cover synthetic credentials only.

Retain Go's inner schema join for any table predicate, including a
predicate nested under OR. That choice also removes databases without
schema rows when another branch of the expression would match.
Malformed CEL diagnostics, uncommon engine values and concurrent
permission changes need further differential tests.

For database transfers, validate source and destination permissions.
Each distinct authorization scope gets an audit row. Go's map iteration
can order denied resources differently. The fixture verifies the exact
message and binary PermissionDeniedDetail for each observed ordering.
Data source credentials are stripped from audited requests using the
sensitive fields in the pinned instance contract.

Preserve per-request commits within a batch. A later invalid update
mask can leave an earlier change committed after parent validation.
Rust also conditions the update on unchanged ownership to prevent a
stale writer from applying a patch after a transfer. The contention
test covers Rust only. Repeated transfers of the same database in one
batch and concurrent instance changes need further testing.

GetDatabaseSchema returns stored raw_dump text. A missing dump without
an admin source returns the comparison error. When live synchronization
is needed Rust returns Unimplemented until engine drivers are available.

When a metadata filter is present, preserve external tables and schema
attributes while omitting views and other non-table collections. This
matches the pinned converter. The differential fixtures exercise common
columns, views, functions, indexes and external tables. Engine-specific
object attributes, malformed descriptors and live sync require more
coverage before declaring metadata parity.

The reference binds host and port equality operands directly into
jsonb_build_object. PostgreSQL cannot infer their types and returns
SQLSTATE 42P18. Rust binds text explicitly. The instance-read suite
requires that exact Go failure and checks the Rust result against the
seeded instance for both predicates. Other compared cases require
matching responses. No connection attempt is made during these reads.

### Instance purge scope

Match resource path components literally when removing history. An
underscore in an instance ID must never match a different instance.
Keep the archived-state predicate on the final delete and roll back
dependent deletes if that predicate fails.

### Instance creation and update parity

Use Go's single transaction per patch and compare the persisted rows
after failed batches. Preserve unknown stored metadata on unrelated
changes. Reject unsupported data source configurations before writing.
A validateOnly connection test that requires a driver returns
Unimplemented. Creation fixtures target a closed loopback port and
cover the stored result when Go cannot sync the new instance.

Go treats the default project differently in two IAM paths. Direct
CreateInstance resolves workspace permissions before rejecting a default
project as an owner. BatchUpdateInstances resolves the named project
before validating the collection. Preserve both error and audit outcomes.

### Scoped data source patches

A patch to a simple password connection preserves untouched metadata.
Reject writes that would require keytab retention, external secret or
other unsupported credential handling. Use disposable signing keys and
the test server when exercising paid plans. No signing material is
included in the recorded cases.

### PostgreSQL preview scope

The pinned Omni driver prefers TLS even when TLS is optional. The first
driver slice limits plaintext password connections to literal loopback
IPs. Remote addresses, tunnels and TLS configurations return Unimplemented
until supported. Driver errors use a category and a generic description
to keep connection parameters out of client messages and audit entries.
The full Go connection diagnostic text is outside this comparison.

### PostgreSQL trust policy

A request with useSsl enabled and verifyTlsCertificate disabled remains
unsupported. The Go driver accepts that combination without verifying
the server. Rust currently supports verified TLS and rejects unsupported
configurations before dialing. Client certificates, filesystem paths,
tunnels and a live external server remain unverified.

### Connection failure categories

For Connect validation calls, keep the failure category in the
bytebase-connection-failure-category response header. PostgreSQL can
report a missing required client certificate under SQLSTATE 28000.
Match its certificate diagnostic before classifying other authorization
failures. For handshake failures tokio-postgres 0.7.19 exposes the phase
through its outer error text. Keep the category regression test when
upgrading the driver. REST omits the header as in Go.

### Certificate rotation

Check the merged certificate pair after applying the full mask. An
intermediate mismatch during rotation must not reject a valid pair
submitted in the same call. A rejected change leaves the prior stored
credentials and connection settings intact.

### Thread filters

Represent an omitted root comparison separately from an empty list.
The former returns events and root comments. An empty list matches no
replies. Validate each resource name against the requested issue before
binding the IDs as a PostgreSQL text array. The CEL parser runs on the
same bounded stack used by the other metadata filters.

### Review status

Expose AVAILABLE as RUNNING, and include end time only for terminal
states. Expose the stored error only for FAILED and map missing or zero
failure codes to UNKNOWN. A read does not trigger a review.

### SQL anchors

Count Unicode code points after normalizing CRLF and CR. Preserve the
last empty line. Whole-line ranges include their end line, so compare
them with column ranges by using column one of the following line as
the exclusive end. A reply leaves the thread state unchanged, including
when its root has already been resolved.

### Pending rollout checks

Go schedules a rollout check when resolving a thread on an issue with a
plan. Until that worker is available, Rust refuses this change without
writing either field. A Rust-only check verifies that the original text
and state survive. PostgreSQL parameters for optional fields explicitly
bind text so NULL tests work in state-only and text-only updates.

### Approval status

Approval finding takes precedence. A completed search without a template
skips approval. Empty decisions are pending, a rejection wins, and all
steps need approvals before the issue reports APPROVED.

### Issue search text

Use bound PostgreSQL prefix terms and an escaped title substring.
The local tokenizer splits on non-alphanumeric characters. Go uses
a separate segmenter. Complex multilingual terms and punctuation
combinations need further comparison before claiming search parity.

### Review workflow boundaries

An edit that needs submission or approval reevaluation must wait for the
workflow implementation. Reject it before changing any fields. Preserve
Go's separate best-effort activity write after a successful transaction.
The search vector uses PostgreSQL simple text processing and needs
broader comparison with the Go segmenter on multilingual SQL projects.

### Draft review targets

The development profile starts SQL review for targeted database
changes. Until Rust can enqueue that work, reject those drafts before
insertion. Test this difference separately from matching draft cases.

### Plan response boundaries

Expose the linked draft and its issue status while omitting the draft's
approval status. Keep detailed check reports and errors out of GetPlan.
GetPlanCheckRun has a separate permission and response contract.

### Plan visibility and paging

Match the pinned ListPlans handler and store. Hide unlinked database
plans unless deleted or composed solely of changes with at least one
release. This rule applies only to lists. The project filter uses exact
equality even for projects/-. A nonpositive page size selects the
default. Reject unsupported disjunctions before querying PostgreSQL.

### Plan check reports

Use the dedicated bb.planCheckRuns.get permission. Preserve the pinned
converter's default public status for AVAILABLE, omit the internal
approval input version and retain int64 precision in affected row counts.
Execution, replica cancellation and stale run recovery are separate work.

### Cancellation and scheduling

Keep the cancellation update independent of signal delivery. Go
broadcasts after persistence and also cancels its local worker. Rust
does not yet run a local plan check scheduler. Replica signal delivery
can be observed using LISTEN in the isolated PostgreSQL fixture.

### Plan writes and dependent review work

CreatePlan and UpdatePlan with allowMissing share validation and ID
allocation. A creation through UpdatePlan retains the update audit
method and needs create permission. Direct SQL targets enqueue checks
after the plan commit. Changes to submitted issue specs can reset
approvals and start a review. Return Unimplemented before mutating
those specs. Preserve the existing
PostgreSQL simple text search limitation for synchronized draft issues.

### Task run names and log reconstruction

Follow the pinned handler's lookup by project, plan and attempt ID after
validating the task ID. GetTaskRun returns the actual stage and task.
GetTaskRunLog keeps the supplied parent. ListTaskRuns applies each
non-wildcard component as a filter. To preserve the Go event order for
equal timestamps, use ctid only as a tie breaker on the append-only log.
A separate stack per operation type handles nested starts, interleaved
replies, orphan responses and unfinished operations.

### Rollout completion after a skip

Skip requests that change no tasks leave the webhook ledger alone.
After a committed skip, clear the prior delivery record and check whether
every task has either been skipped or has a successful latest attempt.
Only the replica claiming completion can close an open deferred creation
issue. Rust performs this best-effort check inline. Go uses the task
scheduler channel. Actual webhook dispatch, replica signal consumption
and local execution cancellation remain pending. The ledger records
claims and provides no evidence of delivery.

### Isolating queue writes from execution

A PostgreSQL fixture trigger suppresses only AVAILABLE to RUNNING
transitions on both test databases. This keeps the queued row observable
while the Go scheduler is active. Tests can verify version changes,
retries, allocation and contention without counting a worker result.
SQL analysis and approval integration remain pending.
Live worker fixtures observe transitions without suppressing claims.

### Group membership at queue time

The plan API evaluates the full database group when deciding whether to
enqueue a check. A positive sampling cap can shorten a nonempty set
without changing that decision. The polling worker applies
the cap to its actual targets. Each explicit rerun evaluates membership
again. A group that has become empty leaves existing check results intact.

### Partial plan check worker

Leave checks that need an SQL analyzer available for a compatible worker.
For supported outcomes, compute the result before claiming and commit
both state changes together. This prevents stranded RUNNING rows on
shutdown. Go commits the claim separately, so other readers can see its
intermediate RUNNING status. Interruption of long-running analysis remains pending.

### Existing SQL sheets

A worker may finalize a check only when all results are known. Sheet
size, missing targets and selected unsupported engines can determine a
result without parsing SQL. Defer the entire run when a spec still needs
analysis.

### gh-ost directive validation

Parse the first complete directive after persisting a plan edit and
before queuing checks. This preserves the saved edit and prior check
when flags are invalid. Read JSON fields in source order so a duplicate
key cannot hide a type error. Keep checks requiring live MySQL or
MariaDB access queued.

### Plan check wakeup

Use a shared Tokio Notify per service. One permit is enough to request
the next scan while a worker is busy. Keep the timer independent of
notifications so a stream of local writes cannot postpone fallback polls.
The cursor still advances one page per scan.

### Abandoned run detection

Keep separate database updates for tasks, plan checks and reviews.
Use PostgreSQL time and evaluate ownership and status in each update.
Plan timeout results encode the approval version as a number with zero
as the default. Review errors preserve the original non-null JSON value.
Use a 25-second deadline per scan and four seconds per heartbeat database
operation to bound waits. Database outages, forced shutdown and delayed
hourly cleanup under replica restrictions still need dedicated fixtures.

### Metadata retention

Run each deletion independently so a failed statement does not roll back
earlier work or prevent later cleanup within the scan deadline. Compute
the OAuth client cutoff using server time as in Go. Use database time
for the remaining cutoffs. Express 90 days as 2160 hours to preserve
elapsed time across daylight saving changes. The one-hour login attempt
retention period must remain longer than all active lockout windows.

### Approval finding after a check

Keep a single consumer and send only after commit and connection release.
A new check with the same approval input version changes PostgreSQL xmin,
so a version check alone cannot protect against a concurrent rerun.
Recheck the approval payload and change labels after waiting for the
advisory lock. Use the same sorted, trimmed and deduplicated labels as issue edits. Events are local and do not survive process exit.
Rollout creation and webhook delivery remain separate work.

### Approval fixtures and replica visibility

Use the existing test-only loopback server with an ephemeral verification
key to exercise licensed rules. The production binary does not read the
test key or the worker test flag. Compare actual stored issue payloads
and web reads. The replica fixture assigns live work to the process UUID
before periodic cleanup, then introduces a second heartbeat for the
separate replica restriction check. This keeps the one-minute ownership
window independent of the 30-second cached replica limit.

### Empty rollout targets

The pinned proto comment describes an empty target as selecting no stages.
The Go filter returns a nil slice in that case and the downstream task
builder regenerates all stages. An explicit environment with no matching
tasks produces an empty slice that survives the builder. Preserve this
observed distinction in Rust. Repeated requests can add another stage
without duplicating tasks from earlier calls.

The current path requires targets to belong to the plan project.
Database creation and release-backed specs return unimplemented until
their task builders are available. gh-ost flag conversion covers ordinary
decimal values. Exotic floating point formats and errors for multiple
simultaneous unknown flags still need comparison.

### Task run ID assignment

The pinned Go store assigns IDs with row_number() over an unordered join.
The local PostgreSQL fixture assigned IDs to tasks 11, 12 and 10 in that
order even though the handler sorted its input. Rust orders candidates
by task ID. Compare the dense project ID sequence and the exact attempts
per task separately. A client matching a generated ID to a specific task
can observe a different order. The queue fixture holds PENDING updates
to isolate admission from the asynchronous Go scheduler.

### Creation sheet and pending worker boundaries

The Go server pins Omni at 39506855859e. Rust implements the statement
builders for the 14 engines enabled for database creation in the source.
The sheet transaction commits before the rollout transaction. A task
insert failure therefore leaves the sheet and project reference intact.
The isolated fixture compares SQL text and digest without opening live
engine connections.

The pending scheduler replaces the entire attempt payload on a capacity
wait or promotion, including any skipPriorBackup flag. This follows
UpdateTaskRunPayload in the pinned source. A test trigger rejects transitions
from AVAILABLE to RUNNING to observe admission without invoking a driver.
The Rust worker reads candidates and active counts from one joined snapshot
per scan. Go performs multiple store reads. Changes to project or instance
state during that snapshot can be observed on different scans. Execution,
failure notifications and the ten-minute HA grace policy remain open.

### Release history at creation time

The Rust query reads existing revisions using DISTINCT ON and reconstructs
missing versions in file order. The pinned store enumerates a cross
product of databases and versions. Both keep the snapshot optional for
missing, archived or non-versioned releases and discard a partial lookup
if another instance fails. Existing tasks retain their creation snapshot
on retries. A release-backed plan without a linked issue can pass a required
approval policy. A linked issue still needs a current approval.

### Review gating during automatic creation

The pinned rollout creator starts missing reviews for SQL targets and
replaces outdated runs even when a release leaves no SQL to review.
An existing current run must be DONE. Open threads still block creation
after a successful review. We recheck the slot under a row lock because
a manual rerun can leave the plan version unchanged.

On direct targets and stale release slots, persist the AVAILABLE slot
before the worker claims it. Go commits the claim independently. A failed
completion leaves RUNNING visible and rolls back changes to old findings.
The live owner can still require a manual retry after a write failure.
Expanded groups and gh-ost sheets outside the worker's targeting logic
retain the earlier inline path when eligible. The in-memory handoff
cannot recover a lost notification on restart.

### Review execution without an evaluator

The pinned scheduler claims the full queue. Rust bounds empty review
completions at two per replica and checks at most 64 eligible attempts
in a scan while engine analysis and AI execution are incomplete. The nearest enforced REVIEW_RULE policy wins.
Without SYNTAX, Go skips standard analysis, even for unsynced databases.
With rules enabled the worker limits empty completion to direct targets
without a reviewer or plans with no SQL to review. AI-enabled reviews and
unsupported targets remain queued. The inline automatic path and queued
worker share the same empty finding and completion event transaction.
The separate worker can leave RUNNING claims on interruption. The stale
replica cleaner handles abandoned claims. External AI calls and result
fingerprint retention still require separate verification.

### Task admission during failover

The pinned pending scheduler alone tracks continuous replica-limit
failure. Multiple workers can observe the same waiting attempts. Keep
the conditional per-attempt update and the per-plan notification claim
separate, preserving prior completion claims. Delivery is still pending.

Go claims active targets and then reads their current metadata. The
initial Rust executor reads target metadata in the claim statement so
it can leave valid attempts available until their drivers are supported.
A concurrent edit can therefore be observed at different times. Neither
side treats a task rejected for target drift as a started migration.

### Identifying a live task session

The pinned handler uses the task ID to select the instance, then uses
bytebase-taskrun-<run ID> as the PostgreSQL application name. It does
not require a persisted run or match the requested stage. The application
name omits the project. On a shared instance a colliding run ID can
identify another project's session. This inherited ambiguity needs
resolution before production deployment. The Rust route currently
supports PostgreSQL with verified TLS or loopback plaintext. Other
engines and the full range of driver errors remain open.

### Restrict rollback previews to known PostgreSQL writes

The pinned omni generator uses a PostgreSQL parser to identify modified
columns and match statement positions. The first Rust implementation
accepts a single, bounded, single-line ASCII statement with unquoted
identifiers, one integer assignment for UPDATE and an optional equality
predicate against an integer. Reject unsupported SQL before generating a
partial restore. UPDATE requires a unique key disjoint from the changed
column. A full parser, search path changes, multiple statements and
other engines remain open.

### Migration failures after admission

Separate freshness rejection from executor failure. Only the latter
sets started_at and can claim PIPELINE_FAILED for a plan. Recheck the
owning replica and RUNNING status on start and terminal writes. Preserve
the independent commits of the status change and delivery claim. A
process crash between those writes can leave a failed attempt without
a delivery claim. The current claim takes a snapshot of missing inputs,
so a concurrent metadata repair can be observed at a different time
than in Go. Attempts requiring a live driver remain available.

### Managed transaction and history boundaries

Execute only fully recognized sheets. A statement outside the supported
subset leaves the entire attempt available. This avoids applying a prefix
before finding unsupported SQL. The replica listener is shared. Each attempt
has a metadata connection and a PostgreSQL target connection. A canceled query is interrupted
and its transaction discarded. The Go client exposes a closed connection
during cancellation. The Rust driver returns the same log representation
for that path.

Target commit and metadata completion are independent. A crash after
commit can leave a pending changelog and a running attempt. A stale owner
can be failed by the existing cleaner. Never infer that replay is safe
from the absence of a successful changelog. Automatic reconciliation
and general recovery remain open.

### Keep authorization state request-scoped

A serial GetTaskRun pilot exposed a throughput regression. The initial
resolver loaded all users twice per end-user request, once during
account lookup and again after membership validation. Keep the original
principal for the duration of resolution. This removes the second read
that could observe a concurrent account edit. Subsequent requests read
the new state. Cache only prepared SQL on each metadata connection,
never users, membership, permission decisions or response data. The
fixed SQL entry point accepts a static string to bound the cache.

### PostgreSQL transaction retries

The pinned omni PostgreSQL driver recognizes the server message
"canceling statement due to lock timeout". Retry a command failure
matching that message only after rollback succeeds. Reuse the same
changelog for all attempts. Before retry number i, wait 150 ms plus
the integer quotient of 100 × i and the project's maximum retries in
milliseconds. A cancellation can interrupt the wait. Recheck ownership
before logging RETRY_INFO and starting the next transaction. Errors
from the metadata connection and unknown COMMIT outcomes never enter
the retry path. PostgreSQL can reject COMMIT while validating a
deferred constraint. Retry only a server-confirmed lock timeout
(SQLSTATE 55P03 with the driver message). A foreign key violation
or a lost connection cannot authorize replay.

### Report missing review metadata conservatively

A missing schema is a failed precondition, distinct from a completed
review with zero findings. Keep the input generation as stored and show
at most three failing targets in the error, with the remaining count.
The SQL claim observes schema availability at claim time. A concurrent
schema sync can change the result of a later review. Groups, mixed
evaluations with synchronized targets and malformed sheets remain open.

### Keep rollout creation separate from comment writes

Persist the comment before notifying the rollout worker. A later rollout
error leaves the edit intact. Repeated resolutions can request another
check. The rollout writer revalidates the current state under lock so a
duplicate request cannot create another set of tasks. The in-memory
queue can lose a wakeup on process exit. A durable recovery mechanism
for missed requests remains open.

### Keep the draft when review scheduling fails

Follow startReview in backend/api/v1/issue_service_review_run.go.
Scheduling happens after commit, so an internal error leaves a usable
draft and the server reports the scheduling failure in its log. A
same-author retry returns that draft without replacing any review.
This leaves a crash window between draft commit and scheduling. A user
with RunReview permission can request a new run. The initial draft
path covers new issues. Rechecking an old review after SQL changes
when AI has since been disabled remains separate work.

### Keep approval evaluation outside the submission transaction

The frontend sends an UpdateIssue mask containing only draft when
submitting a review. Follow SubmitIssue and recordReviewSubmission in
the pinned source. The submitting transaction owns validation and the
draft flag. The worker owns approval and rollout. Submission currently
supports change plans with completed checks in projects without
webhooks. Other valid paths requiring issue creation webhooks, approval
without a completed check or failed non-enforced checks return an
explicit unsupported response before mutation. Activity is best effort.
The notification can be lost between commit and worker processing.
The current activity batch combines label and submission events, so
partial activity-write failures can differ from Go's two inserts.

### Distinguish submission from rollout eligibility

The pinned validatePlanCheckRun accepts a failed or canceled current
check when enforceSqlReview is off. Carry that generation to approval
evaluation. Keep the DONE requirement at rollout creation. Use an
optional generation for a create database plan with no check row.
This extends the initial submission scope. Projects with webhooks
still need delivery support.

### Expand DML only within the existing transactional path

The pinned computeNeedDump skips the schema dump for a DML-only sheet.
Extend that subset without claiming DDL that needs schema history.
Reject expressions, comments and transaction control across the
entire sheet before executing any prefix. Keep the existing size and
ASCII limits. Semicolon splitting is valid only for this restricted
grammar, which excludes quoted values.

### Preserve explicit PostgreSQL isolation on retry

Accept the three isolation levels offered by the pinned frontend for
PostgreSQL and READ UNCOMMITTED accepted by the pinned Go parser
and driver. Pass them through the transaction builder. Leave the
database default intact when the level is absent. Reject unsupported
headers before claiming the run. Autocommit follows the rules below.

### Avoid replaying committed prefixes

The pinned Omni PostgreSQL driver wraps the whole execution function
in a retry loop. Under autocommit a retry can repeat earlier committed
statements. The Rust worker only claims multi-command autocommit sheets
when the project retry count is zero. Other such sheets remain available.
This is a deliberate compatibility gap. A single timed-out autocommit
statement can retry. Only target lock timeout errors are eligible.
Metadata log failures cannot trigger replay.

### Report target failures before SQL evaluation

Preserve previous findings and open threads on a failed review. Keep
the attempt and replica guards for the terminal update. Restrict
resolution failures to supported direct resource forms within the
workspace. Leave cross-workspace matches and plans requiring live
evaluation outside this worker path.

### Reset the review before signaling the plan check worker

Use the linked issue observed under the plan advisory lock. Keep the
queue write separate from the plan change as in UpdatePlan. Reuse
review eligibility checks without creating a manual RunReview audit.
This covers SQL Review V2 for draft edits. Submitted approval resets
and replacing a prior AI-only review after disabling AI remain open.

### Invalidate previous decisions even for repeated spec writes

Follow the pinned review workflow in backend/component/review/plan.go.
Each specs mask increments approvalInputVersion. Activity depends on
a change in the spec set. A failed approval reset rolls back the plan
before scheduling work. Submitted edits without check targets still
require a direct approval wakeup and remain outside this change.

### Use the pinned rollout rule for noncurrent plan checks

The Go approval evaluator skips rule evaluation when the workspace
lacks FEATURE_APPROVAL_WORKFLOW. In that case a label change can
lead to rollout with a missing check or a failed check from an older
version. Follow planCheckRunBlocksRollout in rollout_creator.go. A
current failed check still blocks. Retain generation checks during
target resolution and persistence. Replacing an outdated review
after target removal lets an empty review supersede older findings.

### Keep approval retry synchronous

Follow IssueService.RetryIssueApproval and ApplyApprovalTemplate.
The caller needs the refreshed issue or the finding error. Sending
a worker wakeup alone would hide missing settings. A concurrent
label edit or replacement check invalidates the observed input.
Return the refreshed issue on conflict. A current completed finding
does not create a new rollout request. Pending grant issues require
the access workflow and remain unsupported.

### Reconsider rollout after review results commit

Follow requestRolloutCheck in backend/runner/reviewrun/scheduler.go.
The last unresolved finding can disappear on review completion
without any change to the plan check. The worker delegates the
decision to the same consumer as thread resolution and approval
retry. This preserves the block for a current failure and allows a
plan with no check or a failure for an older version to proceed.

### Separate review ownership from input freshness

Follow ClaimAvailableReviewRuns and CompleteReviewRun in
backend/store/review_run.go. The attempt and owning replica fence the
write. Approval input version describes what was queued. Successful
completion replaces old error fields, retaining the version if present.
Only lock findings that can be superseded or need to be resolved again.
This avoids waiting for an unrelated edit to a closed superseded thread.

### Share PostgreSQL command ranges across validation and execution

The pinned Omni PostgreSQL driver uses pg.Split and logs ByteStart and
ByteEnd. A semicolon in text or a quoted identifier belongs to the same
command. Match the supported grammar from the current byte through the
terminator or end of input. Reject the entire sheet when any suffix
cannot be consumed. Keep the existing 8 KiB cap. Counting validated
commands keeps the autocommit retry guard independent of literal content.

Use a managed target trigger in crash fixtures to count committed writes.
Repeated assignments of the same value would otherwise conceal replay.
A stopped replica can leave a pending changelog even when the target has
committed. Automatic replay remains unsafe in this window.

### Expand preview by backup range and table

The original single-statement restriction is lifted for the bounded
PostgreSQL literal grammar. Match the pinned Omni RestoreSQL selection
and field ordering. A later update that changes the primary key rules it
out for the whole restore. Use an unaffected unique constraint or a
suitable non-partial unique index when available. The original SQL
comment is limited to 1,000 characters before splitting nested comment
delimiters. Unsupported statements anywhere in a sheet prevent partial
preview. SET search_path within a sheet and general expressions remain
outside this implementation.

### Limit simultaneous managed PostgreSQL sessions

The Go running scheduler starts independent non-release migrations
even on the same database. A serial Rust worker let one lock wait
delay every later attempt. Use a bounded JoinSet so a blocked task
can coexist with another attempt. The initial limit of two bounds
dedicated metadata and target connections while testing independent
cancellation and restart. This is a Rust capacity choice. Higher
concurrency and throughput parity remain unverified.

### SQLService history delegates

Use the current message types for the three deprecated RPCs in
sql_service.proto. A project grant permits listing creator-filtered
history in that project. It cannot grant wildcard access or expand
the caller's private Get and Search scope. Keep the documented extra
workspace check on Get for both service names. Query, AdminExecute,
Export and MCP integration require separate coverage.

### Reclaim a review interrupted during completion

Bound the number of simultaneous result transactions to two to limit
metadata pool use. Go dispatches every claimed review independently.
A dead owner's incomplete result must leave the old thread visible.
The cleaner fails the run after heartbeat expiry and retains its
original approval version. An explicit retry advances the attempt.
This does not establish throughput or cancellation during AI analysis.

### Approval and cancellation boundaries

Approver role denial carries the warning marker. Self-approval and
ownership refusals follow the ordinary audit path. Rejecting a step
preserves earlier votes. A creator's new request removes rejected
votes. Final grant decisions need activation and remain outside the
database-change path. External webhook delivery and MCP confirmation
still need dedicated coverage.

Use the pinned Signal descriptor to distinguish task and plan events.
A listener disconnect cannot be treated as task cancellation. PostgreSQL
does not replay notifications sent while disconnected. The listener
adds one idle connection per replica. Live plan check interruption
by approval generation remains open.

### Post-approval grant effects

Keep the vote, grant effect, issue closure and status comment separate,
as in the Go review workflow. A failed grant leaves the approved issue
open. Closure can fail after permission has taken effect. Replaying the
vote could extend access or add a duplicate IAM member. The Rust path
also rejects a change of grant target between observation and vote.

### Limit statement summaries to proven inputs

The pinned executor checks syntax before asking for schema metadata.
A missing schema alone cannot establish the error to return. Restrict
the precondition reports to complete statements in the supported grammar.
Exclude table access, comments, functions and mixed writes. Leave
unsupported reports unclaimed. Never use this recognition to authorize
SQL execution or grant access.

### Review synchronized constant projections

Keep the standard rule set and AI reviews outside this restricted
path. An explicit syntax-only policy allows the same grammar as the
statement report worker. A mixed or unrecognized sheet must not
resolve an old finding. Preserve the two-worker limit and existing
abandoned-run cleanup on restart.

### Wake PostgreSQL after promotion and bound constant reviews

Go promoteTaskRun signals TaskRunRunningTickleChan. The Rust drift
scanner and PostgreSQL executor operate independently, so both receive
a local wakeup after the promotion commits. The retry verifier now uses
BatchRunTasks to exercise that boundary and the API audit. Directly
seeded AVAILABLE runs in other suites continue to exercise polling.

Extend the synchronized review restriction only for complete table-free
constant projections. The pinned default includes eleven rules. No
enforced policy means all eleven apply. Unknown rules and AI-enabled
analysis remain outside the projection path. Keep the independent
execution grammar for writes. A successful projection review grants
no execution permission.

### Keep backup failure separate from migration failure

The Go scheduler clears the pending payload on promotion. Check the
stored skip flag at claim time. A skip requested at enqueue may have
been cleared. An unavailable archive schema or failed copy must stop
before the original DML. Do not invent a new table name or replace an
existing backup on collision. Use chrono Local from the locked dependency
graph to reproduce the server-local timestamp prefix to the second.

Limit row copies to single-line ASCII statements with canonical keywords,
simple lowercase identifiers and an explicit WHERE. Bound the generated
identifier to PostgreSQL's 63-byte limit. Multi-statement writes requiring
row copies, truncation of long identifiers and asynchronous archive
schema synchronization need separate coverage.

### Group prior backups by source table

Use the pinned PostgreSQL analysis engine's first-occurrence order.
Each recognized statement must still fit on one line. Use the executor's
boundaries so a quoted semicolon cannot split a command. Preserve CRLF
as one newline. Defer duplicate target names and unsupported directive
combinations. Do not drop a successfully committed archive when copying
a later table fails. Compare the error context in the backup log separately
from the terminal cancellation status.

### Reuse generated protobuf types across handler builds

Compile the existing Buffa output in the private bytebase-wire workspace
crate. Its build script depends on the same descriptor and generator.
Keep login audit redaction in the backend as a local function so the
transport crate has no knowledge of credentials or session policy.
A descriptor change must rebuild the generated types. A handler edit
can reuse them. Evaluate the cost of the first compilation separately
from later edits with the same protocol inputs.

### Preserve rule-specific ranges and target identity

The same rename anchors the whole PostgreSQL statement and only the
MySQL subcommand. A dropped column anchors the subcommand on both.
Use byte offsets on the accepted ASCII grammar and compare positions
against the Go server. Keep engine-specific identifier handling local.
Keyword lists under src/auth/review_run/worker/rules come from the pinned
omni 39506855859e tables with the accompanying MIT license. PostgreSQL
uses entries other than UnreservedKeyword in pg/parser/keywords.go.
MySQL maps mysql/parser/lexer.go tokens to kwCatReserved in name.go.
Recheck these lists when changing the dependency pin.

### Keep the first schema snapshot separate from migration success

The pinned Go syncer commits the projection, database status and sync
history separately. A later baseline changelog failure leaves the history
intact. Preserve those boundaries and the timestamp comparison in the
upsert. Before claiming a first task, Rust checks whether it can express
the target schema without losing unsupported objects. This introduces
a read before the claim and defers unsupported targets. It leaves a gap
in parity for connection errors and changes during that read. Never use
a partial schema dump as evidence of a complete migration.

### Recovering partially applied PostgreSQL releases

A managed database commit can precede the corresponding metadata commit.
Heartbeat expiry must leave an abandoned attempt failed. It cannot decide
whether a missing revision means the command never ran. Operators need
to reconcile that gap before retrying non-idempotent work. Preserve the
pinned executor's per-file boundary and keep the prior versions visible.

Limit this implementation to canonical references, one live release,
one to sixteen distinct versions and the supported DML subset up to
8192 bytes per file. Prevalidation can defer work the Go executor would
start, including releases with missing sheets. General schema sync,
asynchronous retry after a failed dump and declarative releases remain open.

### Restrict DDL to supported public tables

Accept unquoted public table names and explicit CREATE TABLE, ADD COLUMN,
RENAME COLUMN and changes to NOT NULL within the supported grammar.
Reject the entire sheet before claiming if any command is unsupported.
A requested prior backup still requires separate DDL handling. Preserve
the distinction between transaction rollback and a committed prefix when
autocommit is explicit. The preflight is a point-in-time read. Concurrent
changes or crossing the supported catalog limits can still prevent the
post-run dump, which must be reported separately from the SQL outcome.

### PostgreSQL 18 NOT NULL constraints

Read the catalog name when present, as Omni setNotNullConstraints does.
Keep the name in metadata even if the SQL dump omits the default name.
Earlier PostgreSQL versions supply only the column flag. Defer inherited,
unvalidated and NO INHERIT constraints and ambiguous truncated default
names until the dump can represent them accurately.

### Database synchronization requests

Keep only authorized target identifiers in the in-memory queue. The Go
syncer also keeps its pending set in memory. A restart can lose queued
work. Periodic rescheduling and discovery remain open. Limit each worker
to two concurrent reads per replica while measuring contention. Retain
the existing PostgreSQL transport checks for password authentication,
verified TLS and plaintext loopback fixtures.

### Separate reconciliation from migration history repair

Follow InstanceService.getInstanceCollection by validating membership
for the entire batch before contacting managed databases. Preserve the
committed prefix when inspection of a later target fails. The instance
metadata merge preserves concurrent edits to user-owned fields.
A missing database filter includes all user databases. A present empty
filter includes none.

Follow DatabaseMigrateExecutor.dumpSchemaToHistory on snapshot failure.
Keep the completed task, its error log and its changelog without a
snapshot. A queued refresh may observe a later database state, so only
the live projection can use it. Periodic instance discovery, durable
dispatch and other engine drivers remain separate work.

### Match replica count initialization and role expiry output

NewLicenseService initializes its count to one and timestamps the cache
when the process starts. Wait for that first 30-second window to expire
before asserting that additional heartbeats suspend dispatch. The same
cache supplies GetActuatorInfo and other background workers. Verify the
initial window and resumption separately with synthetic replicas.

The PostgreSQL driver renders a finite role expiry as a local RFC3339
timestamp in the role attribute. Compare the exact text, including the
offset. Preserve the source timezone for this display field while
continuing to store synchronization timestamps in UTC.

### Share the real timer fixture and isolate cancellation keys

Run periodic schema discovery in the replica grace-period fixture. This
shares the same two servers and part of the fifteen-minute wait. Expire
the synthetic replicas before the discovery tick. Compare catalog state on
both sides of the tick and observe the transaction lock. Keep the production
timer unchanged.

Separate task and plan check registrations even when both IDs match.
Include the input generation so a delayed notification cannot interrupt
a newer evaluation. Verify cancellation while a second connection still
holds the sheet lock, since checking terminal status alone misses a
worker left waiting for the database.

### Compare review results per target before grouping

The pinned PostgreSQL reviewer stops its schema scan when an explicit
namespace is absent. A synchronized empty catalog therefore behaves
differently from an empty public schema. Keep both cases and a mixed
target list in the verifier. Filter before hashing so removing a target
that contributed no finding preserves the existing thread. Inspect the
whole sheet before claiming it, since later statements can add a key
or remove the table. Defer those changes until their effects are modeled.

### Separate release checking from creation

Reuse release validation and version sorting without persisting inline
sheets. Check project references even for an applied revision. Keep
already applied files out of analysis and report a changed hash explicitly.
The comparison includes an isolated PostgreSQL target, a missing data
source, a configured but unavailable parser advisor, an empty database
group and a malformed target beyond the sampling limit.

Treat a VCS refresh as a separate metadata operation. The verifier holds
the same advisory key as the store while two requests compete for the
last active slot. It checks that only one new identity survives, recent
users can refresh at capacity and an expired row frees a slot.

### Preserve physical and logical order independently

A key on (tenant, id) may index a table declared with id first.
The migration fixture uses unequal integer widths so reversing the
operator classes changes the result. It also inserts two rows with
the same id under different tenants, drops another column and appends
one after the gap. The rollback fixture drops an existing column and
creates a keyed table before a duplicate insert fails. Both changes
must roll back with the transaction.

### Preserve the original selection through prior backup

Rebuilding a predicate by splitting on AND would break BETWEEN and
could change precedence with OR. Keep the validated text through the
copy and preview. Allow one grouping level and one arithmetic operation
per assignment. Require an unsigned decimal after the operator to avoid
consuming a line comment as subtraction. Unsupported expressions in
any command prevent claiming the whole sheet.

The fixture updates two rows with different initial balances and checks
both values after the subtraction. It executes the preview and compares
the restored rows. A separate preview assigns balance from id plus a
constant and verifies that id stays available as a conflict key.

### Keep CI compilation independent of previous workspace binaries

The shared local target remains outside the checkout. Hosted runners
can reuse third-party Cargo build directories across revisions with
the same lockfile, manifests, image family, architecture and compiler.
Exclude workspace crates from both profiles. Keep the single build
job and revision checks on every published artifact. A cold cache
still runs the same gates. The HA lane needs the real fifteen-minute
periodic sync tick even with a warm cache.

### Distinguish clean DML from an incomplete review

A review that finishes with no findings can supersede open threads
and start an approved rollout. Require a complete classification of
every statement before claiming a mixed sheet. Counting all statements
toward the 64-statement bound keeps a long sequence of clean writes
from bypassing the limit. Compare retained fingerprints after moving
a finding across a clean statement and changing the target order.

### Preserve query history and response SQL independently

SQL Editor requests may set a row limit. The PostgreSQL driver applies
the cap per statement, so the response and its audit copy may contain
rewritten SQL. History retains the entire input string. The comparison
checks latency presence and agreement between each result and its
audit copy, then removes measured durations before comparing servers.

### Use the existing ZIP dependency for SDL

Declare zip 9.9.0 directly with deflate. The spreadsheet exporter already
uses this locked version. Compare decoded files because compressors can
produce different bytes for the same SQL. Keep unsupported object types
explicit to avoid returning an incomplete migration script.

### Preserve the target catalog after DDL

Use the existing post-migration snapshot after a rename or drop.
A later statement can abort the transaction. The target catalog
then still contains the original data and names. A stopped replica
can also leave committed DDL and a pending changelog. Recovery must
retain that distinction and avoid running the sheet again.

### Check primary keys at the end of a sheet

A CREATE without a key can be followed by a valid key addition.
For this bounded form, decide whether to post a finding after scanning
all statements. Keep the original CREATE location for remaining
findings. Restrict key additions to tables created earlier in the sheet
because existing tables require synchronized column and constraint
information from each target.

### Restrict key attachment to new tables in one transaction

The executor needs to capture a complete post-migration snapshot.
Do not infer column types from an IF NOT EXISTS clause, stale metadata
or a previous transaction. Restrict key attachment to proven new tables
and keep the existing 16-column key limit. PostgreSQL validates actual
row uniqueness and rolls back the sheet when duplicate values prevent
index creation.

### Use the selected PostgreSQL endpoint directly

A query must not silently fall back to admin on a reader connection
or entitlement error. Keep the instance synchronization client on
its admin source. Share the TLS and connection setup for both paths
and give editor connections a distinct application name.

### Separate SQL Editor planning from execution

Use PostgreSQL to generate all four plan formats in a read-only
transaction. Only the server supplies the EXPLAIN prefix. The existing
projection grammar excludes user-supplied EXPLAIN, ANALYZE and writes.
Keep this restriction until the parser can validate more statements.

### Keep row policy and connection selection request-local

Compute the minimum positive request, workspace and project cap. Treat
the maximum signed 32-bit integer as unlimited, matching the Go helper.
The project may narrow the cap but has no authority over admin selection.
Use a read-only transaction and preserve the user's SQL in query history.
Fail closed on unreadable licensed policy payloads. Exact Go diagnostics
for corrupt metadata, result byte budgets and configurable timeouts remain
open. General set operations require further type and access analysis.

### Compare exported files after decompression

ZIP libraries may encode the same files with different deflate blocks.
Check the archive CRC, member order, paths and decoded file content.
Use the pinned service descriptor with binary and JSON Connect-Web
clients to check the download envelope. Reject unsupported destinations
and encrypted exports until the requested protections are available.

### Restrict PostgreSQL patterns to literal operands

Accept LIKE, ILIKE, their negations and an optional ESCAPE character
from !, #, @ and ~. Accept a single column followed by || and a quoted
literal. Exclude dynamic expressions and backslash escapes. Keep the
PostgreSQL extension out of MySQL reviews because the dialects can
interpret concatenation differently. A non-idempotent append makes
unwanted replay visible in both the stored value and the trigger log.

### Preserve the grant creation boundaries

The pinned service inserts a pending grant before allocating a project
issue number. Keep the project lock and issue insert in one transaction,
then persist the backlink before attempting activation. Rolling back the
issue can leave a pending grant without a link. Keep that outcome visible
to callers and operators. A retry can create another request.

Treat unrecognized approval expressions as unsupported. Interpreting
one as a nonmatch could grant access without a required human decision.
The initial search vector splits punctuation for Latin words and email
addresses. General language segmentation and approval notifications
remain open.

### Bound schema previews to complete inputs

Keep DiffMetadata separate from filtered GetDatabaseMetadata responses.
An omitted table can mean a requested drop. Reject unsupported objects
in either input before generating SQL. Parse only the accepted SDL
grammar in memory. For changelogs outside the authorized project, use
the same not-found response as for a missing target database.

### Compare spreadsheet values and coordinates

Go writes shared strings through Excelize. The Rust writer emits inline
strings using the existing ZIP dependency. Compare cell addresses and
decoded text, including headers, spaces and exact large integer values.
Reject formula nodes. Validate SQL output by comparing the actual INSERT
text and loading representative downloads into temporary PostgreSQL tables
inside transactions that are rolled back.

### Keep the preview and executor contracts distinct

DiffMetadata generates a limited set of widening changes. The executor
also accepts an explicit integer target type in a submitted sheet.
Validate the entire sheet before claiming it and let PostgreSQL enforce
conversion and transaction semantics. Compare a generated preview
through task scheduling, execution, changelog and sync history.

### Reserve the database name before PostgreSQL creation

The Go executor records the database before running nontransactional
DDL. Lock any matching row, including a soft-deleted one, revalidate
the claimed inputs and restrict the upsert to the requested project.
A failed reservation leaves managed PostgreSQL untouched. Once CREATE
succeeds, an owner error leaves a real database and its reservation.
Following the pinned PostgreSQL driver, a retry that finds the database
skips both commands, so the operator must check ownership separately.

### Preserve the stored form of PostgreSQL defaults

PostgreSQL can add a cast to a literal such as a text value. Use the
server's catalog expression for both history and restore SQL. The task
parser accepts literal forms for declarations and SET DEFAULT, as well
as DROP DEFAULT. The catalog check is separate because a database can
already have defaults before the rollout. Both sides exclude arbitrary
expressions, including sequence and function calls.

### Share the migration lock and the pinned SQL

Reuse LATEST.sql and the four 3.25 scripts verbatim. Record progress
by the last committed history ID. A retry skips completed files, which
matters when adding export roles to existing IAM bindings. The initial
upgrade range starts at 3.24.2. Rust refuses other versions outside
the known range, a non-public current schema, and a public schema
containing relations but lacking the principal marker. These restrictions
differ from the Go startup checks. Keep fixtures on disposable databases
and preserve a snapshot before upgrades with multiple commits.

### Support historical metadata starting at 3.21.0

Accept the known versions from 3.21.0 through 3.25.3. Use the upstream
schema immediately before the 3.21.1 migration as a test fixture. Compare
all 32 recorded steps with the pinned servers. Keep commits per batch
for the programmatic backfill and per file for version records. Use the
existing Rust issue search convention of PostgreSQL simple tokenization.
The fixture checks simple English text. The Go segmenter may produce
different tokens for punctuation and multilingual text.

### Upgrade audit identities in bounded transactions

Use paired ID and reference arrays with unnest for each update. This
retains the Go batch boundaries without generating 20,000 placeholders.
Run the SQL that finishes 3.13.21 after the final batch. The version
remains at 3.13.20 if an audit batch fails.

### Fail and resume on missing historical owners

The 3.15.6 SQL requires an active end user for reassignment of SystemBot
records. Respect that error and leave history at 3.15.5. The test
creates a synthetic owner before retrying. The server never invents an
identity. The earlier scripts through 3.13.20 use normalized trailing
whitespace, checked against source in the startup verifier. The real
Go comparison runs its embedded originals.

### Bound error reconstruction for authentication discovery

Use the existing gateway position parser on failed JSON inputs up to 64 KiB,
with a 64-field scan bound. Ignore unknown Connect fields when locating the
first invalid known value. Preserve decoder errors for unrecognized syntax.
Compare complete responses after normalizing the Go protobuf library's
random space after its prefix. Keep TLS framing strict even when an OIDC
issuer closes without a final TLS alert. Record that difference separately.

### Defer uncertain constraint findings

Follow bytebase/omni at 39506855859e, including mysql/review/schema.go and
pg/review/schema_index.go. Keep named index and catalog-dependent constraint
drops to one statement so a prior rename or USE cannot invalidate lookup.
Defer conflicting constraint kinds across targets, unresolved case folding,
potential check inheritance and non-cascading key drops with foreign keys.
When a drop could need a second primary-key finding, leave the job available
for fuller analysis. Running only part of the policy can release a rollout
with an incomplete review.

### Restrict the scope of PostgreSQL constraint changes

Keep the existing integer and UUID key types and 16-column key bound.
Allow named keys in CREATE TABLE with the same restrictions as unnamed keys.
DROP CONSTRAINT may omit a missing name with IF EXISTS. The worker defers
CASCADE, multiple actions in one ALTER and changes to other schemas because
effects can extend beyond the supported catalog projection. A review finding
for a statement does not imply the executor supports that statement.

### Track both effects of a primary key drop

Extend the earlier DC101 scope to include the PK102 rule when the key loss
can be established from synchronized PostgreSQL metadata or the explicit
MySQL commands. Keep the ordering from Omni for findings with equal
positions. Process both rules regardless of policy list order. Defer mixed
MySQL sheets with renames, unmatched key additions or repeated removals
on the same table. PostgreSQL multi-statement replacements still need a
catalog simulation.

### Keep PostgreSQL unions within the literal query path

Accept numeric, boolean and quoted text columns with compatible nulls.
After two leading nulls resolve to text, reject a numeric or boolean arm
in that position. Leave implicit string conversions and arbitrary
expressions to a future analyzer. Validate the entire batch before opening
the target connection. This keeps table access, masking and grant evaluation
outside the literal-only path.

### Release the heartbeat after stopping schedulers

The heartbeat row is the lease observed by the task and review reapers.
Keep it until top-level workers stop and HTTP requests drain. This also
covers channel consumers that previously outlived their owning schedulers.
The existing ten-second process watchdog remains. A forced exit can skip
deregistration. Nested driver and metadata cleanup can finish asynchronously,
so verify interrupted transactions and persisted state on restart separately.

### Keep shutdown separate from an operator cancellation

An operator can cancel one run by project and ID. During process shutdown
the worker stops writing attempt results and outstanding PostgreSQL drivers
receive a common stop signal. Let the reaper classify an abandoned attempt
on restart. A cancel request can race with a commit and cannot undo an
already committed write. If a target is unreachable, log the drain timeout
and keep the existing process deadline. This leaves uncertain outcomes for
reconciliation after restart.

### Follow explicit primary key names within one change

The pinned PostgreSQL reviewer distinguishes keys supplied by the change
from constraints in the synchronized schema. Only the latter can produce
DC101. Keep the original CREATE as the location of PK101. Defer ambiguous
index names and unsupported statements. The executor accepts key changes
only when it can establish column types from that transaction. An implicit
key name may depend on the live namespace. Avoid guessing it from the
table name or cached metadata.

### Match WinZip AE-2 for every protected entry

The pinned Go writer uses AES-256 with AE-2 for every nonempty password.
Enable the AES feature of the existing Rust ZIP dependency. Its streaming
writer retains AE-2 on files of all sizes. The seekable writer would change
to AE-1 and include a plaintext CRC on larger files. Use fresh library
salts for the statement and result entries. Entry paths remain visible as
in Go. Only the test fixture uses the Go ZIP reader. Compare decrypted
contents and reject modified authentication codes and incorrect passwords.

### Select grants before checking SQL permissions

Filter Export candidates by export permission before preferring unmask
and breaking ties by creation time and ID descending. This preserves an
eligible export grant even when a different grant can unmask data. Keep
EXPLAIN authorization separate. A missing grant or failed lookup falls
back to IAM. When SQL authorization fails after resolving the database,
record a zero-duration failure in history and a warning in audit. Query
returns the denial inside a result and Export returns permission_denied.

### Preserve comparison ranges when a statement has several findings

Use byte offsets within the statement body in each finding fingerprint.
Convert those offsets to one-based Unicode character positions for the
comment anchor. Two identical comparisons at different offsets therefore
remain separate threads. Merge findings for a rule only after it appears
in three distinct statements. In this bounded grammar each statement
occupies one line, so the worker can count changes in line number as it
collects findings. Keep the number of individual findings for truncation
and the statement count for the summary.

### Separate standalone indexes from primary key constraints

Return indexes in catalog name order for Go metadata compatibility. Emit
the primary key first in restore SQL, followed by standalone indexes.
Retain uniqueness, operator class names and direction per key. PostgreSQL
records nondefault NULL ordering in the definition and the restored DDL.
Allow only direct B-tree keys with the default operator class and matching
column collation. Defer partial, expression, covering and concurrent builds.

### Distinguish deferred constraints from unique indexes

A unique index can exist independently of a constraint. Only a catalog
constraint gives the restore script a constraint name and deferral mode.
Keep standalone unique indexes in CREATE UNIQUE INDEX form. Require a
named constraint and direct keys for ALTER TABLE ADD CONSTRAINT UNIQUE.
The database sync verifier accepts --catalog-only for local iteration.
It writes separate results and skips the timed replica and restart phase.
The release and CI commands retain the full verification by default.

PostgreSQL implements deferred uniqueness with an internal trigger.
The relation flag relhastriggers can remain set even after the constraint
is dropped. Inspect current triggers and require the built-in recheck
function on the same constraint, relation and backing index. Defer the
snapshot if a user trigger or any other trigger is present.

### Validate the stored index definition before export

Direct keys must resolve to columns on the table. A catalog definition,
when present, must agree with the index name, schema, table, uniqueness,
key order and direction. Only explicit NULL placement comes from the
remaining key text. Reject unknown clauses to avoid silently dropping a
predicate or included columns. Reuse the catalog reader's literal default
checks when rendering column defaults.

### Keep default changes within the verified PostgreSQL subset

Use the catalog validator for canonical integer, boolean and quoted text
defaults in metadata previews. Emit trailing column drops before changes
to surviving columns. The pinned planner can omit a simultaneous default
change during a type conversion. Reject changes to the same column's
default and type or nullability together until those cases are covered.
The executor accepts the editor's NOT NULL DEFAULT order and an explicit
text cast on a quoted literal. Its existing size limits still apply.

### Distinguish a constraint drop from final primary key loss

The pinned Omni PostgreSQL review rule considers the final primary key
state. Restoring the key settles PK102 while the original DC101 remains
independently actionable. Defer the review if a target lacks the expected
primary constraint or the replacement columns cannot be verified.
Limit this path to a two-statement sheet with direct nonnullable integer
or UUID columns. This keeps other ALTER sequences outside the inference.

### Bound column reads per catalog batch

Use eight tables per query and keep the limit of 128 columns per table.
Return at most 1,025 rows from PostgreSQL so the first row beyond a full
batch is visible. Reject an oversized table or a missing set of columns
before publishing the snapshot. This trades a larger transient buffer for
fewer round trips. The isolated verifier captures executed SQL only on
the disposable managed PostgreSQL target to check statement counts.

### Preserve comments in both projections and restore SQL

Bound public table and column comments to 1,024 bytes each on catalog
reads. Keep index and archive column comments outside this subset.
For transactional task execution accept simple public identifiers and
the existing bounded ASCII literal grammar or NULL. Use doubled quotes
for apostrophes in SQL output. A semicolon inside a quoted comment
belongs to the literal.

### Restrict editor ordering to projected positions

Allow up to 16 sort keys with positions from one through the result width,
using at most three digits. Keep expressions, named keys and relation
reads outside the literal grammar. Match only a numeric LIMIT followed
by an optional numeric OFFSET at the end of a validated statement.
A smaller policy limit replaces the LIMIT digits and preserves OFFSET.
The separate plan and review recognizer keeps its existing grammar.

### Preserve Go string field semantics in issuer discovery

The pinned Go configuration has one string field. A later string for the
same field replaces the previous value, including case variants. A null
leaves it unchanged. An incompatible value invalidates the document even
when a later duplicate is a string. Check for trailing data and retain
strict TLS completion checks independently of certificate verification.

### Compare profile and binding errors on Refresh

Go reads principal and workspace JSONB with protojson before issuing new
credentials. Preserve its error location and message for numeric and boolean
values in string fields and in place of a condition object. Keep the
underlying decoder's rejection for other shapes, lists, duplicate aliases
and syntax failures. Never interpolate the surrounding profile or policy.
The paired verifier compares the entire error envelope after accounting
for Go's randomized space after the proto prefix.

### Check primary key types by membership

Allow plain text, date and boolean fields beside integer and UUID key
members. The limited PostgreSQL history projection still excludes those
extra types as primary keys. Reject unresolved or repeated key members
before claiming a sheet. A declaration guarded by IF NOT EXISTS cannot
prove the shape of a table for a later key change. Keep MySQL rules
separate.

### Retention and stale-run scans share the worker lifetime

Go passes the runner context through the startup and periodic work.
A shared 25-second cutoff in Rust could expire every subsequent query
while an expired token was locked. Use worker cancellation and PostgreSQL
errors as the boundaries for a wait. A lock held indefinitely can delay
later maintenance on that replica. Independent query failures still allow
the next cleanup operation. Keep the periodic HA check and the unguarded
startup scan in their original order.

### Direct submission and draft conflicts

The Create Database screen requests a submitted issue immediately. Apply
the project's label requirement and reject an existing draft so that a
second request cannot submit someone else's work. The plan advisory lock
serializes competing submissions. A failed insert rolls back allocation.
Failure to append activity after commit leaves the issue in place.
Direct webhook delivery and grant creation remain open. Keep the existing
explicit error for projects with configured webhooks before inserting.

### Issue creation webhook delivery

Remove the temporary rejection of submissions on projects with webhooks.
A matching subscription receives up to three attempts with randomized
delays. A provider outage cannot undo an issue. Delivery tasks are in
memory and may be lost at shutdown. The Go transport overlay and Rust
loopback test server let the verifier compare real provider payloads and
retries without sending fixture data to live services.

### Grant retry boundaries

Keep finding, grant completion and issue closure separate, matching the
observed partial writes when activation or closure fails. A retry after
finding completed returns the persisted issue. Unsupported grant rules
fail before writing a finding. Only the request flags for export and
unmasking, constant rules and constant fallbacks are supported here.

### Preserve SQL three-valued logic

Allow NOT on individual predicates and on a single level of grouping.
Keep BETWEEN and its AND together. Passing the original WHERE condition
to PostgreSQL preserves null semantics for backup and mutation. Reject
incomplete groups and trailing unsupported commands before execution.
The review changes are specific to PostgreSQL.

### Delivery claims and external effects

Keep the claim even if a provider is unavailable. A retried plan or an
explicit task skip resets delivery state through the existing transition.
Send outside task transactions and use the shared three-attempt provider
retry. A crash between claiming and posting can lose the notification.
The ledger does not guarantee delivery to a remote endpoint.

### PostgreSQL typed editor projections

Follow the pinned Omni PostgreSQL driver in pg/driver/query.go and
Bytebase rowValue in backend/plugin/db/drivers/result.go. Keep decimal
scale as text and widen the short FLOAT4 decimal for the wire. CSV, SQL
and workbook output use fixed notation. JSON follows Go exponent thresholds.
Accept bounded numeric literals, canonical UUIDs and finite ISO calendar
dates. Reject unsupported cast chains, domains, arrays, nonfinite floats,
invalid dates and unsupported numeric modifiers before executing a batch.
Integer overflow returns the server diagnostic on Query and fails Export.
The constant SELECT recognizer for plan checks and ReviewRun stays
dialect-neutral. General expressions,
zoned times and masking of table columns remain open.

### Grant approval conditions

Evaluate one rule across all targets before considering the next rule.
A matched template retains the review step. Unknown factors, missing
resource extraction and non-Boolean evaluations stop the request. This
is stricter than the Go evaluator when a runtime error would let it
continue. Database-specific role conditions and schema or table extraction
remain open. Role retry supports constant binding conditions only.
The existing issue comparison and post-commit activation remain in place.

### PostgreSQL scalar primary keys

Extend the earlier integer and UUID primary key subset to text, varying
character, Boolean, date, timestamp and numeric columns. Preserve the
guards on partial indexes, custom collations and nondefault operator classes.
Check key order and operator classes in stored metadata, restore SQL and
schema exports. MySQL keeps its separate rules for primary key types.

### PostgreSQL typed schema previews

Require matching ownership, schema comment, encoding, search path and
collation when the draft includes synchronized context. Defer unknown
objects and conversions outside existing integer widening. Only recognize
a complete quoted public table preview with plain lowercase identifiers,
supported scalar types and optional NOT NULL during review and execution.
Quoted defaults, extra commands and general schema planning remain open.
Use PostgreSQL format_type when checking applied previews so size, scale
and time zone differences are visible.

### MySQL prior backup previews

Keep MySQL backup ranges and upsert semantics separate from PostgreSQL.
Exclude generated columns and include ON UPDATE columns when restoring
changes. Require an unchanged nonnullable unique key and defer competing
changed keys, expression indexes, mixed writes on the same target, joins,
and unsupported syntax. Compatibility applies only to previews. Driver
execution and recovery need a managed MySQL fixture.

### MySQL instance preview and validation

Use [mysql_async 0.37.1](https://docs.rs/mysql_async/0.37.1/mysql_async/struct.OptsBuilder.html)
with minimal-rust for the first MySQL inspection path. Set discrete connection
parameters and disable implicit socket switching. Reject nonloopback hosts,
TLS, extra connection parameters and unsupported authentication before dialing.
The fixture uses a dedicated loopback account with visibility of synthetic
databases. MySQL execution, role sync and verified TLS remain open.

### MySQL catalog synchronization

Limit MySQL catalog synchronization to the existing loopback profile.
Read visible accounts from mysql.user with a user_attributes fallback.
Reject ambiguous account quoting and unsupported schema objects. A nonempty
database must retain its earlier snapshot until the driver can represent
all its objects. Scheduled MySQL scans and general schema dumps remain open.

### MySQL InnoDB schema projections

Require a visible primary key and reject unsupported column types,
table options, constraints or mixed column collations before saving.
The managed account must see all objects. Catalog queries have no shared
DDL lock, so structural inconsistencies reject the refresh but a concurrent
DDL change can require another sync. General schema export remains open.

### MySQL SQL editor projections

Keep the MySQL projection grammar narrower than the PostgreSQL parser.
Reject the whole batch before opening a connection when a statement uses
unsupported aliases, casts, functions or table reads. Only constant
expressions have no originating column that needs masking. General MySQL
queries require independent resource analysis and masking checks.

### PostgreSQL 18 editor constraints

Accept the generated table_column_not_null spelling only for a required
column within the PostgreSQL identifier limit. Keep custom names, collision
suffixes and conflicting nullability outside the supported diff grammar.
Earlier versions can still omit the name.

### MySQL review and migration prerequisites

Only claim MySQL migration failures that can be established from metadata.
An available task with a usable source and migration input still needs a
managed execution path. Review key inference remains limited to validated
declarations with legal decimal scale and known columns.

### MySQL database creation

Before execution, require an exact sheet match, a bounded name and known
utf8mb4 collations. Recheck ownership before sending DDL. Cancellation
and replica loss can leave a committed database without a completed
projection. The interrupted run remains visible for recovery. General
MySQL migration execution is still pending.

### InnoDB migration transactions

Restrict MySQL execution to short integer statements on one InnoDB
table with an id primary key. Exclude release sheets, retry policies and
required prior backups. Do not mix DDL with these transactions because
MySQL implicitly commits schema changes. Managed commits and metadata
history remain separate writes.

### MySQL transfers and interrupted commits

The pinned Omni MySQL driver ignores MaxRetries. Preserve a single
transaction attempt even on lock timeout, including when a project has
requested retries. A pending changelog alone cannot tell whether InnoDB committed a
transfer. Do not replay the sheet during stale replica cleanup. Verify
both crash points with a non-idempotent transfer and compare both rows
after restart, along with the abandoned run, delivery and command log.

### MySQL independent statement commits

The pinned driver uses native autocommit. For the accepted integer
DML subset, use one transaction per statement to hold metadata locks
through validation and execution. Suppress transaction control log entries
in this mode. On a failed or interrupted command, never replay an earlier
debit or continue through the rest of the sheet.

### MySQL additive schema migrations

MySQL commits DDL implicitly. Limit the sheet to one additive statement
so the worker never assumes it can roll back a preceding data change.
A crash after schema sync can leave a pending changelog even when the
database and current projection both contain the new column.

### MySQL versioned releases

A committed revision is the skip marker for a versioned release. Never
infer success from a task log. A crash after target commit and before
revision persistence still requires reconciliation. Limit MySQL files to
the existing statement subset and tables valid at preflight.

### MySQL prior backup

Restrict backup to validated single statements with a simple source
database name. INSERT has no existing rows to copy. A skipped backup
does not require archive metadata. A failed copy must stop the migration
before it writes source data.

### MySQL multi-statement backup

A primary key IN predicate is equivalent to the driver union of key
lookups for this restricted grammar. It also avoids copying a row twice
when several commands target one key. A mixed UPDATE and DELETE on the
same table must fail before any archive or managed data mutation.

### MySQL review of migration sheets

Use the original expression offsets so compact SQL remains addressable
in the issue thread. Keep PostgreSQL pattern and grouping extensions
separate. Defer the entire sheet when a term is unsupported.

### Nested review conditions and automatic rollout

Track balanced groups without evaluating operator precedence. The
rule visits both operands regardless of truth values. Collapse whitespace
only in the diagnostic text and retain original ranges for fingerprints.
Reject unknown terms, subqueries and session-dependent escapes.

### Canceling MySQL prior backup

Keep the archive table created by MySQL implicit DDL commit.
On cancellation interrupt the pending insert before the source lock
is released. Render the full backup SQL for the cancellation diagnostic
only when needed. Never start migration commands on this path.

Keep the durable archive after an interrupted completion. The restart
fixture checks its identity and contents before and after recovery.

### Generated MySQL backup columns

Keep a writable integer primary key and exclude generated targets
from direct writes. CREATE TABLE LIKE carries stored and virtual
expressions to the archive. Check computed values again after restore.

### MySQL key lists and rollback

Limit a list to 32 integer keys. Duplicates in one predicate match
a row once. Separate statements can write it again. Keep each original
predicate for cancellation diagnostics and task log ranges.

### MySQL bulk inserts

Send the validated INSERT as a single command. Splitting rows would
change atomicity, error reporting and versioned file retry behavior.
Keep generated fields out of the write set.

### MySQL transactions across tables

Check all table engines, integer keys and writable fields before the
transaction. Keep multi-table prior backups and independent commits
outside this path until each has its own recovery coverage.

### MySQL archive groups

Reject a mixed UPDATE and DELETE on one source before creating any
archive. Keep separate tables independent and preserve the first-seen
order of backup details for rollback preview.

### MySQL mixed writes and durable prefixes

Count plain inserts when calculating archive positions and exclude them
from the restore SQL. A restore recovers old rows, leaving inserts in place.
The preview accepts the same bounded integer insert syntax as execution.
Upserts and REPLACE are outside this scope.

### MySQL release schema dependencies

Versioned files use the revision ledger even when the task requests
prior backup. Standard additive DDL still checks for an archive database
and logs an empty backup detail. Keep live definitions on retry so an
earlier CREATE cannot mask an incompatible existing table.

### Versioned retries after sheet retirement

A durable revision still counts after the project retires its sheet
reference. A deleted revision does not count. If a skipped version
disappears after claim, fail before executing the remaining files to
avoid reporting a partial release as complete. This last race is a
Rust guard with no differential result yet.

### MySQL additive DDL in review

An index does not satisfy the primary key rule. Only a valid key on
declared columns clears the finding. Reject duplicate declarations and
unknown columns during local projection. Keep unfiltered mutations
visible after standalone ALTER statements.

### Reconcile version changes at claim

A revision retired at claim makes the corresponding file eligible
again. A new revision prevents replay. Follow the same checks for
reinstated files as for the initial attempt. If a required sheet is
unavailable, stop before issuing writes from the refreshed list.

### MySQL query and export pages

Validate the entire batch before opening a managed connection. Keep
PostgreSQL casts, alias quoting and NULLS ordering out of MySQL input.
Reject unsupported suffixes even after a valid first statement. Compare
downloaded contents and Connect-Web rows in both wire formats.

### MySQL literal query plans

Check bb.sql.explain for plans even when a read grant exists.
Leave the plan format unspecified for plain MySQL EXPLAIN because the
session chooses it. Explicit JSON is the format requested by the web
visualizer. Reject unsupported formats before opening a connection.

### Typed MySQL editor results

Keep MySQL decimals as text and unsigned integers as protobuf uint64
through Connect-Web. Export unsigned numbers directly to JSON. Read
DATETIME(6) as wall-clock fields in UTC with microsecond accuracy.
Reject invalid dates, out-of-range decimals and computed operands before
executing the first statement. PostgreSQL keeps its own cast syntax.

### MySQL transaction directives and backup ranges

Archive all matching rows before independent commits start. Preserve
the full backup on a later duplicate key error. The successfully committed
prefix remains visible when transaction mode is off. Restore comments
include the header only if the first segment matches the table.

### MySQL bulk insert columns

Require id once in any position and reject duplicate or unknown
columns. Bound each INSERT to 16 columns and 32 rows. Check each row
width before claim and keep one bulk command for atomic failure.

### MySQL multi-column updates

Reject duplicate targets, changes to id and cross-column expressions
during task execution. Require a bounded key predicate before execution.
Keep the first assignment order in restore SQL so repeated changes to
the same column produce a single restore assignment.

### MySQL schema export

Preserve stored order for ordinary MySQL definitions. Sort tables
and secondary indexes for SDL, preserving column and key-part order.
Use metadata for previews and reject unsupported object classes before
returning a partial database definition.

### MySQL schema synchronization and DDL

Allow synchronization of InnoDB tables without primary keys. Keep
key checks for task execution. Guard the dump of unkeyed tables against
implicit key creation and omit session statements from SDL. Escape
secondary index comments once when rendering SQL.

### MySQL synchronized constraints

Support foreign keys within one database. Reject incomplete or external
references before persisting the snapshot. Exclude constrained tables
and the parents of foreign keys from the bounded task executor until
prior backup can account for cascading changes.

### MariaDB preview and catalog sync

Reject nonempty MariaDB schemas before replacing stored snapshots.
Keep creation, persistent connection edits, scheduled discovery and task
execution outside the MariaDB pilot. The full MySQL verifier now runs
in the probes job to balance CI time across existing workers.

### MariaDB SQL editor

Compare MariaDB column types and plan values against its own Go
driver. Preserve the editor boundary for table reads, mutations and
executing plans.

### MariaDB table snapshots

Limit MariaDB table projections to ordinary InnoDB catalogs with
supported defaults. Reject unsupported constraints before persisting
changes. Keep the MySQL session directives for invisible primary keys
out of MariaDB dumps.

### MariaDB constraints and DDL

Preserve the engine default for referential actions. MariaDB omits
RESTRICT and MySQL omits NO ACTION. Retain the pinned Go capability
error for MariaDB SDL and reject cross-database foreign keys before
changing a snapshot.

### MariaDB creation worker

Keep migration tasks outside the MariaDB creation path. Check collation
support before claiming a task. Test a crash between the target commit
and the projection using separate disposable servers for Go and Rust.

### MariaDB rule review

Limit MariaDB findings to the supported syntax, primary key, WHERE
and NULL predicate cases. Keep executable ANALYZE and dialect-specific
DROP forms outside the common path.

### MariaDB data migrations

Defer row archives on MariaDB. Additive DDL records an empty backup
and versioned files bypass sheet backup. Compare target rows after lock contention, rollback
and crashes with independent MariaDB servers for Go and Rust.

### MariaDB periodic discovery and unsynced review

Exercise MariaDB during the HA job's existing fifteen-minute scan.
Set BB_MARIADB_PREFIX for the extracted installation alongside
BB_MYSQL_PREFIX. Go and Rust each use separate loopback servers.

### MariaDB row archives and rollback preview

Check the proposed restore in a disposable transaction and roll it back.
Use ordinary integer columns for MariaDB. Generated columns still require
MariaDB schema support.

### MariaDB generated columns

Accept known generation markers and bounded expressions. Compare
SHOW CREATE TABLE and computed values on a second schema restored from
the dump. Use the same generated-column backup cases on both engines.

### MariaDB timestamp defaults and invisible columns

Accept CURRENT_TIMESTAMP with fractional precision up to six.
Check restored column visibility, timestamp defaults and SHOW CREATE TABLE
against the same MariaDB version. Defer other expressions.

### Standalone Redis discovery

Limit standalone Redis discovery to loopback and a fixed set of commands.
Bound response lengths and use one five-second deadline per operation.
Keep access checks and metadata transactions in the existing services.
No new runtime dependency is required for this limited protocol subset.

### Redis connection lifecycle

Persist an explicit STANDALONE topology and keep Sentinel and cluster
connections outside this driver. Require certificate verification for TLS. Restrict Redis ACL diagnostics
to the expected user and command. A validation request never updates metadata.

### Redis editor reads

Limit standalone editor reads to GET, STRLEN, EXISTS and MGET with
literal keys, at most eight commands and sixteen keys per request.
Reject database switches, writes and masked reads outside the supported scope.

### Migration task prerequisites

Keep Redis sheets with available content outside the SQL executor.
The prerequisite worker may diagnose missing inputs without interpreting
Redis commands. Validate MariaDB backup lookup alongside MySQL.

### Review metadata failures

Keep SQL Review V2 coverage separate from statement report support.
Snowflake does not produce a statement report. Existing guards still defer
analysis of synchronized targets without a supported engine implementation.

### 2026-12-16 Descriptor generator cache reuse

Keep isolated temporary modules for descriptor generation. Reuse Go build outputs across these directories and continue comparing exact descriptor bytes. A corrupt web cache entry fails verification.

### Rollout capability errors

Use the pinned parser capability list for known unsupported rollback
engines. Preserve the pending response for valid backup references on
engines whose restore generator has yet to be ported.

### Submitted plan edits

Honor existing grant issue links during plan edits. A spec revision
invalidates the previous approval even if the IDs are unchanged. Only
a change in the set of IDs creates a spec change comment.

Keep the IAM condition separate from the requested duration. The condition
limits authorization while the duration selects the approval rule. Failed
template discovery leaves a committed request available for retry.

### MySQL and MariaDB TLS

Require certificate verification and a supplied CA on TLS-enabled
MySQL and MariaDB loopback connections. Reject partial identities and
unexpected TLS material on plaintext configurations. System trust and
external hosts need separate coverage.

### InnoDB release columns

Only propagate the known MySQL PROCESS denial to task logs, keeping
other server messages private. Shared tablespace definitions remain
unsupported. Limit the InnoDB CREATE path to an integer id primary key and up to
15 additional distinct INT or BIGINT NOT NULL columns with an optional
zero default. This matches the existing 16-column INSERT limit. Reject
unsupported definitions before claiming work.

### Column removal and key findings

Follow the pinned omni review rules for an ordinary PostgreSQL or
MySQL table. Dropping one part removes a PostgreSQL primary key. MySQL
can retain other parts. Leave dependency analysis, mixed statements
and unsupported catalog shapes for later work. The rule worker does
not run DDL to test a finding.

### Rollout holds and writer contention

Skip target resolution and writer locks when a current review already
holds the rollout. An automatic attempt that becomes stale or returns
to draft rolls back without notifying the task scheduler. Manual requests
retain the original failed precondition errors.

### Redis collection reads

Limit collection reads to explicit fields, members, list positions,
scores and counts. Keep the existing eight command and sixteen argument
limits. Do not accept scans, mutations, arbitrary key lists or connection
state changes. Recognize the specific wrong-type reply without relaying
other server text.

### Redis SQL Editor downloads

Process export errors in statement order. For Redis SQL downloads,
an earlier command failure wins over the missing SQL literal writer.
A successful first command reports the unsupported SQL format even if
a later command failed. Never generate PostgreSQL INSERTs for Redis.

### MariaDB DDL review

The pinned omni MariaDB reviewer checks explicit key removals in
rule_require_primary_key.go and column membership separately in
rule_require_primary_key_columns.go. A single DROP COLUMN triggers
PK102 only when it removes the whole key. Adding back an explicitly
removed key retires PK102 and keeps the independent DC101 thread. Leave
versioned tables, routines and multi-action ALTER outside this subset.

### Missing admin connections in task runs

Do not fall back to read replicas for migration. Keep unrecognized
source lists out of this failure path. Preserve cancellation, replica
ownership and terminal delivery guards. Redis command execution with
a configured admin remains outside this change.

### Release input validation in task runs

Claim predictable input failures under the existing task lock.
Do not fall back to a task sheet or prior backup for an invalid release.
Restrict malformed-name diagnostics to bounded simple ASCII references.
A valid declarative file with an admin connection remains outside this
worker. No DDL is applied by this validation path.

### Additive PostgreSQL declarative releases

Limit declarative execution to a synchronized PostgreSQL target with
an existing baseline and one public table declaration. Allow creation,
no change or one appended integer, bigint, text or boolean column. Defer
destructive changes, constraints beyond nullability, schema comments,
extra objects, complex types and multi-statement input. Generate SQL from
validated identifiers and types. Never execute the supplied SDL directly.

### PostgreSQL declarative baseline and transaction boundaries

Allow multiple new columns within the existing 16-column limit.
Only the exact PostgreSQL default public schema comment can be cleared
by the bounded diff. Reject other comments, column changes and drops.
Preserve failed attempts in history and advance the release pointer only
after successful execution and synchronization.

### Shared PostgreSQL declarative previews and execution

Require all existing columns in order, unchanged, before generating
executable SQL. Restrict task declarations to 16 columns with known
scalar types. Reject unrecognized objects, custom constraints, defaults
and comments other than the standard public schema text. Broader editor
previews remain separate from executable task eligibility.

### Reviewing and executing PostgreSQL schema comment previews

Accept only the exact public schema comment reset by itself or after
a complete supported preview. Reject unknown tails and autocommit mode.
The prefix still passes the existing executor checks before claim.

### Reviews across multiple database engines

Group by the original engine even for common MySQL and MariaDB
statements. Evaluate each dialect independently. Defer the whole run
when a dialect or target is unsupported. This avoids closing existing
threads on partial evidence. Multiple specs remain outside this path.

### Independent multi-spec reviews

Restrict multi-spec reviews to at most 16 total sampled databases.
Defer overlapping targets because Go marks these as affected by other
specifications. Reject partial sheet joins and unsupported units before
writing any findings or resolving previous comments.

### Mixed review eligibility and sampling

Allow overlapping sampled targets for constant projections and
fully recognized UPDATE or DELETE sheets. These checks depend only on
statement text. Keep the separate specification identifiers in the
fingerprints. Defer overlaps involving catalog-dependent operations.

### PostgreSQL default review policy resolution

The broader policy path requires a synchronized empty public schema,
a complete typed preview or a simple integer primary key declaration,
and disabled prior backup. Other catalogs and unsupported statements
remain deferred. An enforced project policy without syntax suppresses
inherited review. Turning off enforcement restores inheritance.

### Default PostgreSQL write review

Keep the default-policy DML path bounded to one public table,
integer assignments and simple integer or NULL predicates. Defer
unsupported shapes and backup-enabled sheets. A claim must not be
based on a partial match across targets.

### PostgreSQL metadata transport

Support explicit local disable and single-host verify-full with PEM roots.
Require a matching certificate and private key for client authentication.
Keep the user, database, connection target, options, channel binding and
TLS mode fixed on reload. Direct URLs remain static. Restart for changes to
certificate contents at unchanged paths. The Go file watcher uses fsnotify
and supports broader changes. Relative paths, cross-database switches,
other pgx modes, multi-host TLS and cloud authentication
remain outside this implementation.

### Typed PostgreSQL write reviews

Admit integer, bigint, text and boolean columns with matching literals.
Allow same-column integer arithmetic and text concatenation. Exclude zero divisors.
Keep the schema fixed across DML. Defer missing, ambiguous or generated columns,
mixed DDL, cross-column expressions and implicit casts. Bound the inspection to 64 statements,
256 tables per public schema and 128 columns per referenced relation.

### PostgreSQL defaults and unique conflicts

Allow qualified insert targets, optional column lists, ordinary literals,
DEFAULT and conflict skipping with an optional column list or named constraint.
Reject conflict updates because they can replace existing rows. Also defer
expression indexes, INSERT SELECT and RETURNING. Validate the entire sheet
before claiming a task.

### Default MySQL and MariaDB write review

Require signed int, bigint or text references across all sampled InnoDB
targets. Handle ordinary equality, NULL tests and null-safe equality.
Keep PostgreSQL qualification, arithmetic and concatenation out of the
MySQL grammar. Other storage engines, generated fields and SQL mode
dependent expressions remain deferred.

### Structured PostgreSQL editor values

Allow bounded literal projections with JSON, JSONB, INET, CIDR and MACADDR.
Reject backslash escapes, invalid documents, CIDR inputs containing host bits
and ordering by plain JSON. Keep table access, expressions and arbitrary
type names outside the constant projection path.

### Binary data and zoned timestamps in the PostgreSQL editor

Keep ordinary SQL strings free of backslash escapes. Allow a single
hex prefix and complete byte pairs only under an explicit BYTEA cast,
with standard-conforming strings enabled locally. Require an explicit UTC
or numeric offset for TIMESTAMPTZ literals from 1970 through 2099. Unknown
zone names fall back to UTC. Differences between Go and Rust zone database
versions outside the fixtures remain unverified.

### MySQL and MariaDB column defaults in migration sheets

Allow key-only inserts to take defaults for all omitted fields. Keep an explicit integer id for every inserted row in both MySQL and
MariaDB. Reject DEFAULT in the key, duplicate assignments, expressions such
as DEFAULT(column), and upserts in this path. The target database determines
the outcome when an otherwise eligible column lacks a usable default.

### MySQL and MariaDB primary key ranges

Keep ranges on the integer primary key within the same 32-key budget
as explicit lists. Accept BETWEEN and paired inclusive lower and upper bounds.
Reject reversed ranges, disjunctions, expressions and one-sided ranges in
the task path. Rollback preview can read these range forms without issuing
the original statement against the target.

### Compound filters under full review policies

Allow up to sixteen AND or OR terms and integer lists of up to 32 entries
in this path. A column must have the expected type on every sampled target.
Limit references to 256 per table. Keep nested expressions and subqueries
outside this full-policy eligibility check.

### MySQL and MariaDB binary projections

Restrict binary casts to quoted text and NULL with an optional width
from 1 through 255. Accept complete hexadecimal byte pairs and bit literals
of at most 64 digits in constant projections. Keep binary UNION arms
separate from ordinary string arms and reject arbitrary expressions.

### SQL editor timestamp precision

Allow a single precision digit from zero through six in temporal literal
casts. Support explicit PostgreSQL timestamp zone clauses. Keep existing date, time and explicit zone checks. PostgreSQL defaults
to six fractional digits when the result has no type modifier. Each target
applies its own rounding rules. Exports retain the Go formatter's fixed width.

### PostgreSQL task conflict updates

Accept a column list or named constraint as conflict target and allow
literal, DEFAULT and EXCLUDED column assignments. Keep expression targets,
conditional updates and RETURNING unclaimed. Standard upserts requesting
prior backup stay pending until preimages can be archived reliably.

### 2026-12-17 PostgreSQL SQL editor pilot

Measure process RSS and PSS at idle and every ten timed requests.
Reject samples with child processes. Keep raw cgroup memory separate because
the application shares its cgroup. Compare complete responses after removing
the server timer and retain all paired runs.

### SQL editor request overhead

Cache the fixed database lookup statement on each metadata connection.
Keep all workspace, project and database parameters request-specific and
recheck authorization. Avoid caching query results or managed connections.
The paired pilot uses the same workload and sampling as the initial run.

### Redis editor collection windows

Require canonical integer endpoints with the same origin and a maximum
of sixteen positions across a batch. Defer open-ended, score-based and
nested replies. Keep numeric ranks, TYPE and expiry reads on the authorized
database and validate the response shape for each command.

### MySQL and MariaDB duplicate key updates

Require a single primary index on id for duplicate key updates to
existing tables. Keep secondary indexes out until index conflict selection
is covered. Reject key changes and repeated targets. A mixed sheet with
an upsert cannot use the plain insert exemption for prior backup. Rollback
preview still requires a supported before image.

### Prior backup failure for duplicate key updates

Match the pinned Omni backup generator for MySQL and MariaDB. Both
reject a sheet containing ON DUPLICATE KEY UPDATE because its existing rows
cannot be recovered from a plain insert. Preserve the missing archive error
first. A persisted skipPriorBackup bypasses this check for the specified run.

### Tenant role for PostgreSQL task execution

Match the PostgreSQL driver option in the pinned Go source. A failed
role switch must stop execution even if the login could write directly.
Use the live catalog and quote the role as an identifier. Restrict tenant
claims to supported DML without an active prior backup. The InnoDB drivers
do not use this project option.

### PostgreSQL tenant migration ownership

A tenant backup opens its driver inside the backup log interval. A role
failure ends the backup before migration history. A versioned release opens
its changelog before the driver and records revisions for successful files.
Tenant database creation and declarative changes remain outside this path.

### PostgreSQL provisioning and declarative roles

Apply tenant mode to PostgreSQL migrations only. A maintenance
database can have an owner with no permission to create other databases.
Preserve the requested owner change after creation and the existing
reservation, cancellation and recovery paths.

### Tenant SQL summary checks

A denied owner role is an error result for the plan and an advice for
the affected release file. Keep the existing restrictions on statement
grammar, transport and project scope. Connection failures outside the
verified driver contract remain unsupported.

### InnoDB SQL summary checks

Use the existing bounded constant grammar on synchronized MySQL and
MariaDB targets. Leave release checks with engine-specific advisor rules
unsupported until their findings can be compared with the pinned parser.

### INSERT VALUES summaries

Limit VALUES summaries to up to 32 INSERT statements
with at most 32 rows each. Require explicit public qualification for
PostgreSQL and unqualified MySQL or MariaDB tables. Keep mixed statements,
expressions, upserts and unhandled advisor rules outside this
path. Counting never executes the supplied SQL.
Defer approval for unsupported small sheets or missing report data.
Using a partial set of variables could incorrectly select a fallback.

### PostgreSQL VALUES review

Consume string literals with doubled quotes before recognizing tuple
and statement separators. Support explicit public tables, up to 16
columns and 32 tuples per statement. Defer expressions, unresolved
column types and default substitution during review. Conflict updates
still require a validated key.

### Redis migration scripts

Support up to 64 simple ASCII SET, GET, HGET and SELECT commands
within an 8 KiB sheet on a standalone instance. Record byte ranges and
errors. Drain read replies without retaining values. Stop on the first
error. Commands already accepted by Redis remain committed. Never retry
a write after losing its response. Leave unsupported scripts, releases
and prior backup requests outside this path.

### Redis arguments and backup markers

Mirror the pinned Redis tokenizer for whitespace, quotes, escapes and
adjacent fragments. Bound the number of commands and arguments before
claiming. Prior backup emits only a start marker when requested because
the pinned driver has no backup generator. An explicit skip suppresses
that marker. No archive or prior backup flag is created.

### Redis editor arguments

Keep separate command allowlists. Decode the full read batch before
opening a target connection. Reject writes, database switches, control
bytes, semicolons and invalid UTF-8 operands. Preserve the eight-command
limit and the aggregate read window of sixteen.

### Release INSERT limits

Compare each VALUES list against STATEMENT_INSERT_ROW_LIMIT. File
and release totals still include every statement. PostgreSQL quotes
the statement without a terminator. MySQL and MariaDB include one.
Query-sourced inserts still require a separate estimation path.

### Default InnoDB insert reviews

For ON DUPLICATE KEY UPDATE require a single primary index on id
and assignments from matching VALUES columns. Leave ambiguous indexes,
DEFAULT expressions and unresolved column types outside this path.

### Redis task cancellation boundaries

Keep the existing Rust stop between Redis commands pending a decision
on late cancellation. The pinned Go driver uses a sticky session.
On the tested path it executes the remaining commands, including DEL,
after accepting cancellation. Rust retains earlier writes and stops.
The verifier reports this difference separately. Neither behavior
provides rollback of a completed Redis command.

### Redis transaction groups

An error inside the EXEC array does not undo other queued writes.
Match the pinned driver by evaluating the outer result and draining
all elements before the next command. Refuse nested groups and
unterminated transactions before claim. A worker that loses ownership
before EXEC closes its connection without sending EXEC.

### Versioned Redis migration files

Use the committed revision to skip a file on retry. A prior SELECT
cannot redirect the next file. Ordinary Redis commands commit separately
and MULTI only groups writes on its connection. Neither makes the Redis
write and PostgreSQL revision insert atomic. A crash between them can
leave unrecorded effects.

### Engine selection for plan, release and review checks

Use explicit engine identities for checks that Go skips. An unknown
engine or a missing Rust evaluator cannot establish a clean review.
A stale database outside the issue project stays unclaimed on the
direct no-reviewer path. CheckRelease uses a narrower list because
the summary may need a driver even when plan reports are disabled.
Keep schema and revision checks ahead of the file-only result.

### Sample instance admission

Mirror the external PostgreSQL deployment and unconfigured SaaS
target responses. A deleted reservation still consumes the sample
entitlement for a missing project. A valid project reaches the manager
availability check before any quota or provisioning step.

### Neon branch discovery

Bind Neon continuation tokens to the deployment secret, workspace,
destination and project filter with the pinned HMAC and AES-GCM format.
Allow page size changes. Preserve per-project and per-branch failures
as RPC status details and return shared provider failures to the caller.
Tests use a local TLS provider and a synthetic CA scoped to child
processes. Live provider behavior and database import remain open.

### Neon instance import

After admission, surface per-entry errors to the React import form.
Report UNKNOWN when a write might have committed so that callers can
reconcile the instance list before retrying. Forward provider error details
on the wire and omit them in audit records. Never include raw driver
diagnostics or provider credentials in the response.

The Linux TLS verifier runs both servers with private mount namespaces.
Only those children see the fixture endpoint at 127.0.0.2. The target
uses a disposable certificate and SCRAM credentials. On a runner without
user namespaces this comparison must run locally. The ordinary provider
and authorization comparisons run on every CI runner.

### Review completion under contention

Waiting for a reviewer to release a comment row can outlast a scan.
A failed completion on a live replica is ineligible for heartbeat recovery.
Use the scheduler lifetime for the write, as in the Go runner. Retain the
two-writer cap and shutdown cancellation. Two indefinitely held locks can
still occupy both writers until release or shutdown.

### PostgreSQL nullable updates

Limit COALESCE and NULLIF to one identifier and one literal. Preserve
the guard on the entire sheet when an argument is an expression or a
subquery. DEFAULT is valid as a complete assignment. Existing restrictions
on primary key changes in restore preview remain in effect.
