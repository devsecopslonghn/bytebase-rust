# MFA completion credential dependency

Source pin: 746a8d401e9ecce10deec8e0069efe67660cef11. This implements the actual
completeMFALogin credential stage, before final Login admission/session issuance.
Health, Logout and Refresh remain the public routes. Password, MFA and session
dependencies do not yet constitute a complete Login API.

Observed source: completeMFALogin, challengeMFACode, challengeRecoveryCode and
loginAuthMethodFromMFATempToken in backend/api/v1/auth_service.go;
claimLoginAttempt, challengeMFAAndClear and clearLoginAttempt in
backend/api/v1/auth_service_lockout.go; GetUserByEmail/UpdateUser/scanPrincipalRow in
backend/store/principal.go; GetUserEmailAndLoginMethodFromMFATempToken in
backend/api/auth/auth.go; pquerna/otp v1.5.0 totp/hotp implementations.

src/auth/mfa_credentials.rs verifies the existing HS256 MFA token codec before any
attempt claim, including v1 kid, expiry/not-before and MFA audience. It uses the signed
subject verbatim, never a submitted email or an email normalized differently from the
token. Absent OTP and recovery fields are rejected without consuming a guess. Present
empty fields are guesses; OTP takes precedence even when empty or wrong and a valid
recovery code is also present. Fresh tokens and original login methods share the same
(identity,MFA) attempt bucket. Five failed guesses lock the next request; a full lock
also refuses a valid recovery code. The existing atomic attempt store owns the window.

User lookup reads real global principal metadata using the existing uncached source
semantics. The credential result can contain a deleted user, as source does here:
actual Login must reject it before provisioning or issuing any token. OTP validation
uses SHA1 HMAC, six decimal digits, 30-second periods and neighboring counters, matching
source defaults. Ring supplies HMAC/constant-time comparison; no custom hash primitive
is introduced. Reusing a valid OTP with the same temp token succeeds during its valid
window in the measured source flow; no new replay store is invented.

The [data-encoding 2.11.1 specification](https://docs.rs/data-encoding/2.11.1/data_encoding/struct.Specification.html)
supports the source base32 alphabet, padding, ignored CR/LF and unchecked trailing bits.
The adapter preserves source trim, byte-count padding before simple uppercase, rejects
multi-character uppercase expansion and rejects concatenated separately padded secrets
(the library otherwise permits those). Source OTP compatibility notices are retained
under third-party/pquerna-otp. This is an evaluated protocol adapter, not a claim that
all arbitrary malformed encodings or future Unicode versions are equivalent.

Recovery comparison uses subtle constant-time equality. The first matching list entry
is removed, including a stored empty entry or one of several duplicates, as source
does. The returned original user retains its other MFA fields, while the database patch
constructs a new MFAConfig with only live otpSecret/recoveryCodes; source drops pending
enrollment fields in this path. The narrow PrincipalResolver.replace_recovery_mfa
operation updates only the global principal primary key in an explicit transaction,
reads/decodes RETURNING metadata before commit and preserves other user rows and fields.
It is not a general UpdateUser implementation. A real trigger error or suppressed update
returns internal and leaves the code stored, with the failed attempt still counted.
Success clears only the token subject's MFA bucket, retries once after a clear failure,
and logs a persistent failure while retaining the successful credential result.

Original login-method provenance survives MFA completion: idp and email_code remain
those methods; old/missing/unknown methods fall back to password. Source token validation
does not require issuer or exp presence and permits additional audiences/future iat;
those measured source behaviors are preserved. A signed MFA token does not by itself
produce a session, bypass downstream workspace checks or authorize protected APIs.

## Measured recovery overlap

Source Login uses a read/compare/replace UpdateUser operation. The newer atomic
Store.ConsumeRecoveryCode exists but is not called by this source helper. The harness
holds the target principal row, starts two independent cold-Store credential requests,
and observes both actual UPDATE principal statements waiting on PostgreSQL locks
before release. The second waiter can queue behind the first, so the observer counts
blocked recovery UPDATEs rather than requiring both to name the original lock holder.
Both Go and Rust then return two successes for the same recovery code; the stored list
omits it, and a subsequent sequential replay is refused. Raw records retain both
results and blocked_recovery_writes=2. No single-spend or concurrent factor-revocation
safety is claimed. Changing that behavior requires a separately reviewed semantic fix.

## Verification and remaining scope

The development oracle copies original helper bodies unchanged, adapting only package
ownership and minimal AuthService wiring, and calls actual Go Store methods. Each
request uses a fresh cache-disabled Store, with two independent Stores in the overlap
case. Two disposable full source metadata schemas keep side effects isolated. This is
service/dependency verification, not a public Login wire/frontend test.

The release gate records 214 comparisons: fixed and pre-epoch/period-boundary OTPs,
matching secrets across 40 decoded byte lengths with padded and unpadded lowercase
forms, malformed secret/code cases, token tampering/time/kid/audience and accepted
source claim shapes, optional-field precedence, cross-token lockout/reset, signed
identity, login-method fallback, real/deleted/unknown users, duplicate/empty recovery
entries, sequential replay, observed overlapping writes, metadata field preservation,
kind/identity collisions, real SQL/no-row failures, successful clear retry and persistent
best-effort clearing. Original and Rust returned values and principal snapshots compare
exactly. Attempt identity/kind/counters compare exactly; only database wall-clock
last_attempt_at is omitted across separate schemas. Guard tests with the attempt table
absent prove invalid tokens/codeless requests fail before DB claim.

```sh
cargo build --locked --release --bins --examples
python3 benchmarks/verify_mfa.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/mfa_probe
```

Raw cases/summary are benchmarks/results/mfa-{cases,summary}.json. Focused RFC/source
OTP security assertions are in tests/mfa_credentials.rs. CI runs the release differential
and uploads raw evidence. Existing password/principal regressions cover the shared reads.

Open requirements: MFA challenge issuance/license gating in actual Login, general v1
request/response codecs and optional presence on the wire, policy/provisioning/web-type
admission, IDP/email-code authentication, profile/audit/session finalization, public user
MFA enrollment/administration and atomic recovery methods, default/warm caches,
deadline/disconnect propagation, arbitrary JWT/protoJSON diagnostics and full resource/
performance coverage. The full backend migration remains active.
