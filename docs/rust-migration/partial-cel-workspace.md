# Checked partial CEL and conditional workspace discovery

Source pin remains 746a8d401e9ecce10deec8e0069efe67660cef11. Previous checkpoint
49e1316 remote CI 48930818014 completed successfully. Its original cel-core candidate
remains a reproducible dev-only baseline with 33 differences, not an authorization engine.

The local Rust fork, crates/bytebase-cel, retains upstream cel-core 0.5.1 parser,
checker, evaluator, inline tests, source hashes and MIT/Apache notices. Its package
name is bytebase-cel 0.5.1-bb.1 and it is not published. Upstream revision is
77277ec6a336646d946ee549a5012116378b82e4. A committed source patch and checked exporter
make the derivative reviewable separately from the unchanged upstream code. Go BSD
notice is retained for Go time.ParseDuration behavior. No Go runtime or native FFI
dependency was introduced.

src/auth/iam_condition.rs declares the source IAM variables, checks expressions and
evaluates request.time with four missing resource attributes represented as distinct
Unknown values. Unknown propagation covers strict operations/functions, collections,
conditionals and comprehensions. Logical decisive false/true dominates; otherwise
unknown dominates ordinary errors like source partial evaluation. Strict argument
errors remain errors. Source successful non-bool/residual results are accepted;
undeclared variables and unsupported/failed operations are not treated as unknowns.
The source one-MiB codepoint limit is enforced before compilation.

Timestamp string conversion/arithmetic retain Go local/fixed/UTC location, while
comparison uses instants and zero-argument accessors use UTC, matching source standard
overloads. Duration parsing, range, overflow, integer/string conversion and microsecond
spellings match source time.Duration. The expanded gate also found map addition and
dynamic string/bytes indexing that the candidate accepted but Go rejected; the fork
rejects those operations. Raw permission/error differences were fixed, not normalized.

Verification: 622 expressions across UTC, Asia/Ho_Chi_Minh, America/New_York and
Europe/London: 2,488 exact value/error-and-boolean outcomes match the real source
common.EvalBindingCondition. It includes the original 67 fixtures, 500 generated
unknown/error/boolean combinations, collections/comprehensions, nanosecond/timezone/DST
arithmetic, duration precision/overflow and dynamic-type rejection. Error text is
retained but not equality-tested. No expected-difference allowance is used for the
partial gate: any outcome difference fails it. Upstream baseline gate still checks
its explicitly documented differences.

src/store/workspaces.rs implements source FindWorkspace/ListWorkspacesByEmail against
existing PostgreSQL metadata. SQL filters active workspaces and WORKSPACE/IAM policy,
matches users, scoped group email/legacy ID or optional allUsers, then validates selected
bindings using pinned protojson and evaluates conditions at one request-time snapshot.
It skips CEL error/false bindings, propagates malformed binding/payload or SQL errors,
deduplicates valid workspaces and preserves source created_at ordering. Actual source
does not filter policy.resource, enforce or role in this method; the Rust read follows
that observed behavior. Source general auth membership remains a distinct operation.

CEL processing runs outside async worker threads, with four blocking evaluations at
once. The metadata connection is returned before waiting for a CEL slot. This is a
bounded execution choice, not a memory/latency parity measurement. Cancellation of
blocking evaluation and source cache/runtime context behavior still need acceptance.

47 cases compare release Rust against the real cache-disabled Go Store on separate
full pinned PostgreSQL schemas. Exact workspace IDs, payloads, ordering, selection
and deduplication are compared. Error cases compare error classification and retain raw
diagnostics; exact public API error text is not established by this store gate. Real
failures use malformed JSONB or temporarily renamed policy table, restored afterward.
Group collision tests prove two equal emails exist in distinct workspaces, mutate the
target membership and assert the other scope remains unchanged. Other cases cover
group ID/email fallback, raw group role behavior, expired/future/unknown/invalid CEL,
deleted workspaces, allUsers admission, resource/type/enforce behavior and payload
decode ordering. No source SQL or oracle body is replaced with a success callback.

WorkspacePayload was added through the reproducible descriptor exporter. Descriptor
hash/provenance are recorded in proto/README.md. The existing 40 principal plus 24
metadata JSON cases and 64 HTTP cases are regression gates. Source remains unchanged;
all task processes/private database clusters are stopped and removed.

Reproduction after release bins/examples build:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --bins --examples
python3 benchmarks/export_cel_patch.py --check
python3 benchmarks/verify_cel.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/iam_condition_probe --variant partial --fixtures benchmarks/fixtures/cel-partial-expressions.json
python3 benchmarks/verify_workspaces.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/workspace_probe
```

Current limits: selected IAM behavior is tested, not full CEL conformance. Parser
recursion/AST complexity and evaluation-cost/cancellation limits need direct source
boundary tests before public route adoption. The original upstream parser is recursive;
the codepoint cap alone does not establish equivalent resource behavior. Arbitrary
extension, numeric/dynamic/proto and historical timezone corner cases remain in full
CEL parity scope. Exact diagnostics, request cancellation/clock boundaries and broad
cached policy/resource APIs remain incomplete. Two ignored illustrative upstream
doctests remain as supplied upstream; executable upstream tests are not skipped.

The app still exposes health/Logout only. Next work is to finish these resource/error
boundaries and integrate real Refresh using the now implemented conditional workspace
read, existing token/session/principal/license/cookie and audit dependencies. Rotation
must consume before validation and retain original absolute expiry and subject/workspace
binding. Login/signup/project/frontend and all broader migration scope remain active.

Follow-up: [refresh-slice.md](refresh-slice.md) records the actual Refresh route and
additional parser, deadline and disconnect evidence. The preceding paragraph describes
this workspace checkpoint; broader CEL/cache/error limits remain explicit.
