# Signed license and session policy dependency

Observed source: backend/enterprise/license.go and plan.yaml,
backend/api/auth/header.go, backend/store/setting.go, proto/store/store/setting.proto
at 746a8d401e9ecce10deec8e0069efe67660cef11.

Implemented in src/auth/session_policy.rs. The subsequent [Refresh slice](refresh-slice.md)
integrates this dependency; Login remains pending. SessionPolicy reads the real scoped SYSTEM and WORKSPACE_PROFILE
settings through PostgreSQL and the existing pinned protojson descriptor decoder.

LicenseVerifier verifies PKCS#1 RSA RS256/RS384/RS512 signatures with configured
trusted public keys, v1 kid, issuer/audience, nbf, valid plan and Enterprise workspace
binding. PSS/HMAC, tampered signatures/payloads and malformed claims do not grant a
paid plan. Source dev/prod public keys and full feature configuration are embedded
with reproducible provenance. Expired valid licenses fall back to Free while retaining
expiry; trial/Team binding exceptions, nil/Go-zero expiry and integer-to-int32
conversion follow the source. Missing/invalid license or unreadable settings follow
LoadEffectiveSubscription's Free fallback. This is not GetVerifiedStateUncached,
whose error contract is different and remains unported.

Session durations default to one hour/seven days. Actual plan features control
workspace overrides; only positive whole-second fields activate them. Duration
conversion saturates like protobuf AsDuration; password rotation caps refresh duration
when enabled. Bad/missing workspace profile falls back to defaults. Access-cookie
expiry uses the refresh duration, preserving Refresh's ability to inspect expired
access JWTs. Refresh-cookie Max-Age truncation, source HTTPS-prefix behavior,
HttpOnly/SameSite/Path and clearing-cookie attributes are preserved for minted tokens.

Verification compares 74 cases with the actual source LicenseService bodies and
actual Go Store on two isolated full-schema PostgreSQL databases. The harness copies
license.go unchanged except its package name, along with its public-key/plan assets.
It copies the original cookie/duration functions, changing the package qualifier and
replacing only cookie time.Now() with a fixed fixture clock. License nbf/expiry still
use each process's real clock; fixtures stay away from the time boundary. Each Go
request creates a new service and cache-disabled Store, so evidence covers cold reads.

The oracle generates an ephemeral 2048-bit RSA fixture key in memory, writes only its
public key and uses the source Config.PublicKey injection. Rust receives that same
test public key as configuration. No request selects a trust key and no signing key
is committed. Raw evidence includes signed synthetic fixture tokens and normalized
subscription/features/durations/cookies, never the fixture private key. Rust tests
also load both pinned trust keys and verify untrusted claims cannot unlock features.

Cases cover all three RSA algorithms, plan/binding/expiry/claim failures, incorrect
signature and payload, profile aliases/fractions/overflow/invalid values, two
simultaneously paid workspaces with distinct settings, DB failure and cookie boundaries.
Outputs are compared exactly. The release probe is a development oracle adapter;
the product has no Go runtime dependency.

Reproduce after building release examples:

```sh
python3 benchmarks/export_license_config.py --source ../bytebase-source --go /path/to/go --check
python3 benchmarks/verify_session_policy.py --source ../bytebase-source --go /path/to/go --binary target/release/examples/session_policy_probe
```

Open requirements: license/setting cache TTL, invalidation and singleflight; operational
license APIs/signing/limits/instance activation/HA/metrics; arbitrary Go JSON parser
corner cases and exact parser error text; expiry-clock boundary/cancellation races;
custom RSA keys outside ring's 2048–8192-bit range; arbitrary cookie-value sanitization.
Cookie issuance is scoped to server-minted safe token values and current positive
policy durations. These gaps prevent a full license/auth parity claim.

Next: Refresh calls Store.FindWorkspace, whose workspace.deleted and CEL-conditioned
bindings differ from the general auth membership resolver already ported. Port and
verify that path before wiring rotation. Do not reuse general membership as an
unconditional CEL grant. Actual Refresh must retain consume-before-validation,
absolute refresh expiry, subject/workspace binding, cookies and audit side effects.
