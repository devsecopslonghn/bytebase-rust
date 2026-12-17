# Password credential stage and login-attempt lockout

Source pin: 746a8d401e9ecce10deec8e0069efe67660cef11. Previous 8ee992e CI run
48934267426 completed successfully. This checkpoint implements necessary Login
dependencies, not a public Login endpoint or completed authentication flow.

Observed source: AuthService.getAndVerifyUser in backend/api/v1/auth_service.go,
claimLoginAttempt/clearLoginAttempt in auth_service_lockout.go, Store.ClaimAttempt/
ClearLoginAttempt/DeleteStaleLoginAttempts in backend/store/login_attempt.go,
GetAccountByEmail/ResolvePrincipalAsUser and global user reads in store/account.go
and principal.go, NormalizeEmail/IsValidEmail in common/util.go. Login invokes this
credential stage before web/type admission, deactivation, workspace provisioning,
restrictions/MFA, token/session issuance, user-profile conversion and audit.

src/store/login_attempts.rs implements the real PostgreSQL operations using the
existing unchanged schema and request-owned pool machinery. Composite (identity,kind)
upsert claims are atomic. Credential kinds restart the quiet window on an accepted
claim; EMAIL_CODE_SEND anchors the fixed window to its first accepted claim. A full
window refuses without touching the row. Expiry and cleanup use strictly-before DB
now(), not process wall clocks. Missing clears are no-ops and kind/identity isolation
is retained. The source 2048-byte structural guard runs before acquiring a DB lease.
Unspecified kind is rejected; unknown numeric kinds keep source enum-string behavior.

src/auth/password_credentials.rs normalizes the email and applies the source ASCII
email syntax before claiming any slot. Go simple Unicode lowercase differs from
Rust's full lowercase at U+0130; the adapter retains Go's ASCII result there. A claim
precedes actual account lookup and bcrypt checking. Missing accounts and bad passwords
have the same credential error and lockout bucket. Five guesses are allowed, the
next returns resource_exhausted, and fresh credentials cannot bypass an already-full
window. Correct credentials resolve the actual end-user or source minimal machine
principal. Success clears only that identity's PASSWORD bucket, retries once after
a real clear error and logs a persistent error while returning the verified credential
like source. Later Login stages still must reject deactivated users or web machine
login and apply all remaining policy; this result grants no API permission/session.

Bcrypt uses the [bcrypt 0.19.3 implementation](https://docs.rs/bcrypt/0.19.3/bcrypt/)
and [subtle 2.6.1 digest comparison](https://docs.rs/subtle/2.6.1/subtle/trait.ConstantTimeEq.html).
The crate's strict high-level verifier rejected source-accepted historical markers
and trailing hash bytes in the executable comparison. The adapter therefore reads
the hash according to pinned golang.org/x/crypto/bcrypt framing, then calls the Rust
cryptographic core with decoded salt and source NUL/72-byte key behavior. It compares
the source's 31-byte encoded result in constant time. Source old-marker acceptance
does not bypass bcrypt computation; wrong passwords remain false. Newer-than-source
major versions, malformed costs and invalid salts are refused. Key generation uses
source cost 10, random salt and a 72-byte generation limit; Rust's $2b$ output is
verified by Go (whose generator uses $2a$), and vice versa. Source Go BSD notice is
retained in third-party/go/LICENSE for translated framing behavior.

A four-slot semaphore bounds concurrent blocking password work; bcrypt runs outside
Tokio async workers. This is a bounded implementation choice, not performance parity.
Source valid stored cost bounds remain unchanged; no arbitrary cheap-work cap is
substituted. Cancellation/zeroization and untrusted stored high-cost corruption need
their own broader acceptance before claiming general runtime hardening parity.

Verification: 123 records on separate disposable full-schema PostgreSQL databases.
The credential oracle runs the original getAndVerifyUser and lockout helper bodies,
copied only to change package ownership, with the actual Go Store (cache disabled and
recreated per request). It reads real principal/service/workload tables; no successful
account/password callback is injected. Store operations normally call actual Go Store.
The exact DB-time boundary additionally executes the unchanged full login_attempt.go
bodies on an explicitly owned SQL transaction via a small DBTX adapter, freezing now()
without changing SQL or comparison operators. That transaction is rolled back.

Cases include Go-issued hashes for empty/NUL/UTF-8/binary/71/72-byte inputs, positive
and wrong passwords, version/cost/salt/truncation/trailing mutations, 100-byte verify,
two-way newly generated cost-10 hashes and refused oversized generation. Email cases
cover Go whitespace and simple-case mapping, local/domain syntax and invalid bytes.
Lockout cases check all defined kinds plus unknown enum value, structural byte caps,
two independent identities, proven colliding kind buckets and selective clear, strict
expiry boundary, credential vs send-window timestamps, stale-only purge and twenty
contending claims (exactly five grants). The locked-row variant observes pg_stat_activity
blocking before release, so contention is not inferred merely from worker launch.

Credential cases compare real user/profile/MFA shapes, including the source stage's
deleted-user and machine-principal result, unknown-account lockout, correct-password
refusal while locked and successful clear after window reset. Trigger-induced failures
prove both one-failure retry (sequence reaches two) and persistent best-effort clear
semantics. A renamed table proves invalid structural keys are rejected before DB
read and genuine claim failures propagate. Successful clearing of one account leaves
another locked identity unchanged. No session or audit record is created at this stage.

Raw outputs and table snapshots are in benchmarks/results/credential-cases.json.
Returned values compare exactly; DB error cases preserve raw errors and compare error
classification. Only last_attempt_at is omitted when comparing separate databases'
clocks; refusal/unchanged, fixed-window and rolling-window timestamp invariants are
asserted directly within each backend. No counter, grant, identity, kind or result
is normalized. Probe fixtures contain synthetic passwords/hashes only.

```sh
cargo build --locked --release --bins --examples
python3 benchmarks/verify_credentials.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/credential_probe
```

Open requirements: full Login request/response protobuf/wire integration, audit and
workspace provisioning, password restrictions/domain/license/seat/reset policy, MFA/
recovery/IDP/email-code paths, default/warm caches, request deadline/cancellation,
arbitrary historical malformed bcrypt framing/salt edge cases and full Unicode
normalization corpus. General store API caps outside tested i32 maxima also need
source equivalence if introduced by callers. No permissive Login shortcut is exposed;
health/Logout/Refresh remain the public routes. Broader migration stays active.
