# Actual Refresh RPC and CEL resource boundaries

Source remains pinned to 746a8d401e9ecce10deec8e0069efe67660cef11. Previous d8c236b
remote CI run 48932195902 completed successfully. This slice adds the actual Connect
/bytebase.v1.AuthService/Refresh route using existing PostgreSQL metadata. The shared
service/routes moved from src/auth/logout.rs to src/auth/service.rs; Logout behavior
remains covered by its full-app regression gate. Fieldless Refresh request/response
use wire-equivalent Empty codecs, pending general v1 generation/reflection.

Observed source contracts: AuthService.Refresh and issueSessionCookies in
backend/api/v1/auth_service.go; auth/header.go and tokens.go; store/principal.go,
web_refresh_token.go and workspace.go; common/cel.go; Refresh annotation in
proto/v1/v1/auth_service.proto. Refresh has allow_without_credential but **no audit
annotation**. The differential checks zero audit rows even for valid authenticated
requests; adding an invented audit row would break source behavior.

The handler validates malformed Authorization syntax before dispatch, extracts the
raw refresh cookie, atomically consumes its hashed row, then validates expiry, actual
end-user state, signed access-token subject/workspace and conditional workspace
membership. Validation failures after consumption do not restore the spent token.
Signature extraction intentionally skips expiry/audience/issuer/kid/nbf admission,
following the source helper; normal API admission still checks those requirements.
A valid stored refresh session and matching user/workspace remain mandatory. Real
license/settings determine issued access duration and access-cookie lifetime; a new
32-byte opaque refresh credential is hashed and inserted with the original absolute
expiry, never a sliding session extension. Source cookie attributes and header/cookie
precedence are preserved. Failed issuance returns no cookies and does not restore
the old row. BYTEBASE_RELEASE_MODE selects trusted dev/prod public keys at startup;
no request can select a trust key.

Metadata operations in src/store/request.rs retain operation ownership across caller
cancellation. A deadline covers pool wait and database operations. On cancellation,
the request receives the context error while an owned task sends PostgreSQL CancelRequest,
drains the pending protocol, then closes the canceled connection without recycling it.
Cleanup is bounded at 15 seconds, matching pgx's cleanup window; the pool slot remains
held during cleanup. This avoids returning a connection while cancellation could hit
its next borrower. This wrapper is used for Refresh user/session/workspace/settings
reads; it does not establish cancellation parity for every store method or Logout.

The valid Connect timeout is captured before Connect dispatch and propagated through
Refresh instead of allowing the candidate runtime's outer timer to substitute a
504 request-timeout envelope. Source's blocked session DELETE surfaces an internal
500 context error. Body receipt, timeout header edge cases, other transports and
all deadline windows are still incomplete; this adaptation is scoped to the measured
Refresh requests.

A preliminary row-lock experiment released the lock immediately after receiving the
Go timeout response and observed the sent DELETE completing during asynchronous
cleanup. The final deterministic gate keeps the lock until pg_stat_activity proves
that cancellation has removed the blocked query. It then releases the lock and
asserts the original token survives in both backends. The same observation is made
for an HTTP disconnect. This tests cancellation completion, not an impossible guarantee
that no already-sent query can ever commit after a deadline. The exact response/commit
race is not normalized into a universal no-side-effects claim.

CEL resource work preserves actual source behavior: one MiB of codepoints (not UTF-8
bytes), source expression recursion/selected AST path limits, balanced flat logical
chains and parity-collapsed repeated unary operators. The adapter uses a 16 MiB stack
per evaluation to support accepted nesting; workspace scheduling still bounds four
concurrent blocking evaluations. Source EvalBindingCondition uses Eval, receives no
cancellation context and configures no cost budget. Rust does not invent one or turn
failed evaluation into a grant. Parser failure skips the binding like the source.
Full complexity/cost/recursion conformance remains broader than the selected tests.

Verification uses the complete original Go application, built without handler edits,
on a fresh isolated PostgreSQL cluster. Go initializes metadata; a dump seeds a
separate Rust database. Source --ha disables metadata caches so each fixture mutation
is actually observed; this cold-read gate is not default/warm cache parity. No key
or policy success callback replaces source behavior. Fixtures stay away from expiry
clock boundaries and use synthetic secrets/accounts only.

The full-app gate covers 105 comparison records: JSON/protobuf requests, success and
replay, expired/future/MCP access tokens, signature and subject/workspace binding,
header/cookie precedence, deleted users/workspaces, conditional/unknown/error CEL,
allUsers, short remaining session lifetime, HTTP/HTTPS cookie attributes, gzip and
genuine consume/user/insert failures. Three records cover deadline/disconnect under
an observed row lock and 16 simultaneous requests per backend with exactly one winner.
Twelve additional calls use source-version Connect-web with the actual AuthService
descriptor: two rotations plus replay per codec/backend. Returned credentials are
matched against the database and retain the original expiry.

Generated JWT/opaque bytes and clock fields are nondeterministic. Before normalization,
each signature/header/claim shape is verified, iat/exp and cookie expiry/Max-Age are
bounded against that request's observed start/end time, opaque entropy shape is
checked, and each returned refresh credential's hash is matched to its DB row. Only
those validated random/time values are replaced for cross-backend comparison; raw
responses/state are retained. No permission, subject, workspace, expiry policy or row
count is normalized away. JSON/protobuf error envelopes/status/state/cookies otherwise
compare exactly.

Four raw parser diagnostics differ: malformed user-profile and IAM-binding metadata,
each in JSON and protobuf. Both backends return internal/500, no cookies, consume the
old token and create no replacement/audit; their parser error wording/column offsets
differ. benchmarks/fixtures/refresh-diagnostic-differences.json enumerates the exact
reviewed messages. The gate rejects changed differences; source random proto-prefix
space/NBSP is normalized only in that diagnostic fixture, with raw strings retained.
The summary reports these gaps explicitly, not universal wire equality.

The CEL resource gate runs each expression in separate source/Rust processes with
an observation timeout, and rejects process crashes. Its 32 shapes include source
recursion boundaries for parentheses/addition/member/global calls, long unary/logical
chains, and ASCII/multibyte strings at/above the codepoint cap. It stores expression
hash/size and bounded raw diagnostics. The existing 2,488-outcome checked partial CEL
suite, 47 workspace reads and earlier principal/session-policy/token/Logout/HTTP gates
are regression evidence, not proof of full auth replacement.

Reproduction:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/export_cel_patch.py --check
python3 benchmarks/verify_cel_limits.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/iam_condition_probe
python3 benchmarks/verify_refresh.py --source ../bytebase-source --go /path/to/go --node /path/to/node --binary target/release/bytebase-rust
```

Open requirements: exact metadata parser diagnostics/general JSON decoder corner cases;
default/warm metadata/license cache TTL/invalidation; paid-license end-to-end cookies
(the separate 74-case signed-policy gate covers that dependency); arbitrary DB/drop/
network/deadline race windows; production metadata TLS, source CLI/config and shutdown
cleanup; browser CORS/cookie UI workflows; full CEL conformance and other protocols.
Login/signup/project APIs, engines/jobs/metadata lifecycle/integrations and full
performance migration remain active. No production deployment or full-auth completion
claim is made by this checkpoint.
